# ENTANGLE Hardware Security Reader — 3D Enclosure

Ready-to-print **2-piece snap-fit enclosure** sized specifically for:
- **ESP32 DevKit V1 (30-pin):** `51.5 × 28 mm` (with Dupont wires tucked inside)
- **RFID-RC522 (`HW-126`):** `60 × 40 mm` (sits flat inside the lid under a **`1.6 mm` RF-transparent top**)

## Files
- **`entangle_base.stl`** (`82 × 56 × 28 mm`) — base shell with rear **Micro-USB cutout (`12 × 8 mm`)**, ESP32 floor rails, and 4 corner lid-stop pads.
- **`entangle_lid.stl`** (`82 × 56 × 5.6 mm`) — friction-fit lid with **`60.6 × 40.4 mm` RC522 centering cradle** and USB clearance notch.
- **`entangle_reader_enclosure.scad`** — parametric **OpenSCAD** source adding **5 mm rounded corners**, **recessed NFC tap rings** on the top surface, and a **3 mm LED pinhole**.

## Print Settings (Zero Supports Needed!)
- **Orientation:**
  - `entangle_base.stl` — flat on its bottom
  - `entangle_lid.stl` — **top face down** flat on the build plate
- **Material:** **PLA or PETG** (matte black looks like a commercial security token dock!). **Avoid carbon-fiber / metal-filled filaments** — they block the `13.56 MHz` RF field.
- **Layer height:** `0.2 mm` | **Perimeters:** `3` | **Infill:** `20%` | **Supports:** **Off**

## Assembly (2 Minutes)
1. Drop the ESP32 onto the floor rails with its **Micro-USB port aligned to the rear cutout**.
2. Route the 7 jumper wires upward neatly over the ESP32.
3. Seat the **RC522 flat inside the lid's cradle** (antenna face against the `1.6 mm` top wall; add a tiny strip of double-sided tape if desired).
4. Press the lid down cleanly onto the base — done!
