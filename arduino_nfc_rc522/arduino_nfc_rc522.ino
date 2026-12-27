// A.N.Sx Vault card reader (MFRC522 / RC522 over SPI) — protocol v2
//
// Drop-in firmware for the low-cost MFRC522 (RC522) SPI RFID kit + MIFARE Classic 1K (S50) card/keyfob.
// Speaks the exact same 115200-baud Protocol v2 as `arduino_nfc/arduino_nfc.ino`, so the A.N.Sx Vault
// desktop app works automatically with zero app changes:
//
//   VERSION                     -> ANSX_READER 2
//   UID:<ms>                    -> UID:<uid hex>            wait up to <ms> (max 60000) for a card
//                                  ERROR: No card
//   READ:<uid>:<keyA>           -> DATA:<C|D>:<32 hex>       block 4 of THAT card; C = custom key, D = factory key
//   WRITE:<uid>:<keyA>:<data>   -> SUCCESS: Written          writes block 4 and locks sector 1 with <keyA>
//
// IMPORTANT HARDWARE WIRING (POWER RC522 FROM 3.3V ONLY — NEVER 5V!):
//
//   RC522 Pin  | Arduino Uno / Nano      | ESP32 DevKit
//   -----------+-------------------------+-------------------------
//   3.3V       | 3.3V (NEVER 5V!)        | 3V3
//   GND        | GND                     | GND
//   RST        | D9                      | GPIO 22
//   SDA (SS)   | D10                     | GPIO 5
//   MOSI       | D11                     | GPIO 23
//   MISO       | D12                     | GPIO 19
//   SCK        | D13                     | GPIO 18
//   IRQ        | (not connected)         | (not connected)
//
// Requires library: MFRC522 (by GithubCommunity) — install via Arduino IDE Library Manager or:
//   arduino-cli lib install "MFRC522"

#include <SPI.h>
#include <MFRC522.h>

#if defined(ESP32)
  #define SS_PIN  5
  #define RST_PIN 22
#else
  #define SS_PIN  10
  #define RST_PIN 9
#endif

MFRC522 mfrc522(SS_PIN, RST_PIN);

const uint8_t FACTORY_KEY[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
const uint8_t DATA_BLOCK     = 4;     // sector 1, block 0: 16-byte identity secret
const uint8_t TRAILER_BLOCK  = 7;     // sector 1 trailer: key A | access bits | key B
const uint8_t ACCESS_BITS[4] = { 0xFF, 0x07, 0x80, 0x69 };  // factory access conditions: key A full access
const uint16_t SELECT_MS     = 2500;  // re-selecting a card already sitting on the reader

char line[112];
uint8_t uid[10];
uint8_t uidLength = 0;

void secureWipe(void *ptr, size_t n) {
  volatile uint8_t *p = (volatile uint8_t *)ptr;
  while (n--) *p++ = 0;
}

void setup() {
  Serial.begin(115200);
  while (!Serial) delay(10);
  Serial.println(F("BOOTING..."));

  SPI.begin();
  mfrc522.PCD_Init();
  delay(50);
  mfrc522.PCD_SetAntennaGain(mfrc522.RxGain_max);  // maximize RF range on HW-126 clones

  // Verify the RC522 actually responds over SPI (0x00 or 0xFF means bad wiring or dead/unpowered module)
  byte ver = mfrc522.PCD_ReadRegister(MFRC522::VersionReg);
  if (ver == 0x00 || ver == 0xFF) {
    Serial.println(F("ERROR: Didn't find RC522 board (check 3.3V power and SPI wiring)"));
    while (1) {
      delay(1000);
    }
  }

  Serial.println(F("ANSX_READER 2"));
  Serial.println(F("READY"));
}

// ── helpers ─────────────────────────────────────────────────────────────────────────────────────
int8_t hexValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

const char *parseHex(const char *s, uint8_t *out, uint8_t n) {
  for (uint8_t i = 0; i < n; i++) {
    int8_t hi = hexValue(s[2 * i]);
    if (hi < 0) return NULL;
    int8_t lo = hexValue(s[2 * i + 1]);
    if (lo < 0) return NULL;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return s + 2 * n;
}

void printHex(const uint8_t *b, uint8_t n) {
  for (uint8_t i = 0; i < n; i++) {
    if (b[i] < 0x10) Serial.print('0');
    Serial.print(b[i], HEX);
  }
}

void releaseCard() {
  mfrc522.PICC_HaltA();
  mfrc522.PCD_StopCrypto1();
}

// Detect and select a card within `ms` milliseconds.
// Uses BOTH REQA (PICC_IsNewCardPresent) and WUPA (PICC_WakeupA) so a card that stays stationary
// on the RC522 between UID -> READ -> WRITE commands is reliably re-selected every time.
bool selectCard(uint16_t ms) {
  mfrc522.PCD_StopCrypto1();
  // Brief RF field reset drops any HALTed or half-selected card back to IDLE reliably.
  mfrc522.PCD_AntennaOff();
  delay(8);
  mfrc522.PCD_AntennaOn();
  delay(8);
  unsigned long start = millis();
  do {
    mfrc522.PCD_WriteRegister(MFRC522::CollReg, 0x80);
    byte atqa[2];
    byte atqaSize = sizeof(atqa);
    MFRC522::StatusCode r = mfrc522.PICC_RequestA(atqa, &atqaSize);
    if (r != MFRC522::STATUS_OK && r != MFRC522::STATUS_COLLISION) {
      atqaSize = sizeof(atqa);
      r = mfrc522.PICC_WakeupA(atqa, &atqaSize);
    }
    if ((r == MFRC522::STATUS_OK || r == MFRC522::STATUS_COLLISION) && mfrc522.PICC_ReadCardSerial()) {
      uidLength = mfrc522.uid.size;
      if (uidLength > sizeof(uid)) uidLength = sizeof(uid);
      memcpy(uid, mfrc522.uid.uidByte, uidLength);
      return true;
    }
    delay(25);
  } while ((unsigned long)(millis() - start) < (unsigned long)ms);
  return false;
}

bool authBlock(const uint8_t *keyBytes) {
  MFRC522::MIFARE_Key k;
  memcpy(k.keyByte, keyBytes, 6);
  MFRC522::StatusCode st = mfrc522.PCD_Authenticate(
    MFRC522::PICC_CMD_MF_AUTH_KEY_A, DATA_BLOCK, &k, &(mfrc522.uid)
  );
  secureWipe(&k, sizeof(k));
  return st == MFRC522::STATUS_OK;
}

// Select the card matching `want` (4-byte UID) and authenticate sector 1, trying `key` first and
// then FACTORY_KEY. Returns 'C' or 'D', or prints an ERROR line and returns 0.
char openSector(const uint8_t *want, const uint8_t *key) {
  if (!selectCard(SELECT_MS)) { Serial.println(F("ERROR: No card")); return 0; }
  if (uidLength != 4) { releaseCard(); Serial.println(F("ERROR: Not Mifare Classic")); return 0; }
  if (memcmp(uid, want, 4) != 0) { releaseCard(); Serial.println(F("ERROR: Wrong card")); return 0; }
  if (authBlock(key)) return 'C';

  // Failed authentication drops the card out of ACTIVE state: clear CRYPTO1 and wake/re-select it.
  mfrc522.PCD_StopCrypto1();
  if (!selectCard(SELECT_MS) || uidLength != 4 || memcmp(uid, want, 4) != 0) {
    releaseCard();
    Serial.println(F("ERROR: Card moved"));
    return 0;
  }
  if (authBlock(FACTORY_KEY)) return 'D';

  releaseCard();
  Serial.println(F("ERROR: Auth Failed"));
  return 0;
}

// ── protocol v2 ─────────────────────────────────────────────────────────────────────────────────
void cmdUid(const char *arg) {
  if (!arg || !*arg) { Serial.println(F("ERROR: Bad command")); return; }
  for (const char *q = arg; *q; q++) {
    if (*q < '0' || *q > '9') { Serial.println(F("ERROR: Bad command")); return; }
  }
  long ms = atol(arg);
  if (ms <= 0 || ms > 60000) ms = 60000;
  if (selectCard((uint16_t)ms)) {
    Serial.print(F("UID:"));
    printHex(uid, uidLength);
    Serial.println();
    releaseCard();
  } else {
    Serial.println(F("ERROR: No card"));
  }
}

void cmdRead(const char *arg) {
  uint8_t want[4], key[6], buf[18];
  const char *p = parseHex(arg, want, 4);
  if (!p || *p != ':' || !(p = parseHex(p + 1, key, 6)) || *p) {
    secureWipe(key, sizeof(key));
    Serial.println(F("ERROR: Bad command"));
    return;
  }
  char which = openSector(want, key);
  secureWipe(key, sizeof(key));
  if (!which) return;

  byte bufSize = sizeof(buf);
  MFRC522::StatusCode st = mfrc522.MIFARE_Read(DATA_BLOCK, buf, &bufSize);
  releaseCard();
  if (st != MFRC522::STATUS_OK) {
    secureWipe(buf, sizeof(buf));
    Serial.println(F("ERROR: Block Read Failed"));
    return;
  }
  Serial.print(F("DATA:"));
  Serial.print(which);
  Serial.print(':');
  printHex(buf, 16);
  Serial.println();
  secureWipe(buf, sizeof(buf));
}

void cmdWrite(const char *arg) {
  uint8_t want[4], key[6], data[16], trailer[16];
  const char *p = parseHex(arg, want, 4);
  if (!p || *p != ':' || !(p = parseHex(p + 1, key, 6)) || *p != ':' || !(p = parseHex(p + 1, data, 16)) || *p) {
    secureWipe(key, sizeof(key));
    secureWipe(data, sizeof(data));
    Serial.println(F("ERROR: Bad command"));
    return;
  }
  if (!openSector(want, key)) {
    secureWipe(key, sizeof(key));
    secureWipe(data, sizeof(data));
    return;
  }
  MFRC522::StatusCode st = mfrc522.MIFARE_Write(DATA_BLOCK, data, 16);
  if (st != MFRC522::STATUS_OK) {
    releaseCard();
    secureWipe(key, sizeof(key));
    secureWipe(data, sizeof(data));
    Serial.println(F("ERROR: Write Failed"));
    return;
  }
  // Lock sector 1 with the card's own key (A and B); factory access bits preserve safe future writes.
  memcpy(trailer, key, 6);
  memcpy(trailer + 6, ACCESS_BITS, 4);
  memcpy(trailer + 10, key, 6);
  st = mfrc522.MIFARE_Write(TRAILER_BLOCK, trailer, 16);
  releaseCard();
  secureWipe(key, sizeof(key));
  secureWipe(data, sizeof(data));
  secureWipe(trailer, sizeof(trailer));
  if (st != MFRC522::STATUS_OK) {
    Serial.println(F("ERROR: Key Write Failed"));
    return;
  }
  Serial.println(F("SUCCESS: Written"));
}

// ── main loop ───────────────────────────────────────────────────────────────────────────────────
void loop() {
  if (!Serial.available()) return;
  size_t n = 0;
  bool overflow = false;
  unsigned long start = millis();
  while ((unsigned long)(millis() - start) < 200UL) {
    if (!Serial.available()) {
      delay(1);
      continue;
    }
    int c = Serial.read();
    if (c < 0) break;
    if (c == '\n') break;
    if (c == '\r') continue;
    if (n < sizeof(line) - 1) {
      line[n++] = (char)c;
    } else {
      overflow = true;
    }
  }
  line[n] = '\0';
  if (overflow) {
    unsigned long drainStart = millis();
    while ((unsigned long)(millis() - drainStart) < 100UL) {
      if (!Serial.available()) { delay(1); continue; }
      if (Serial.read() == '\n') break;
    }
    secureWipe(line, sizeof(line));
    Serial.println(F("ERROR: Line too long"));
    return;
  }
  while (n && line[n - 1] == ' ') line[--n] = '\0';

  if (strcmp(line, "VERSION") == 0) Serial.println(F("ANSX_READER 2"));
  else if (strncmp(line, "UID:", 4) == 0) cmdUid(line + 4);
  else if (strncmp(line, "READ:", 5) == 0) cmdRead(line + 5);
  else if (strncmp(line, "WRITE:", 6) == 0 && strlen(line + 6) == 8 + 1 + 12 + 1 + 32 && line[14] == ':') cmdWrite(line + 6);
  else if (n) Serial.println(F("ERROR: Unknown command"));
  secureWipe(line, sizeof(line));
}
