// ENTANGLE Hardware Security Reader — Parametric 3D Enclosure
// Fits: ESP32 DevKit V1 (30-pin, 51.5 x 28 mm) + RFID-RC522 HW-126 (60 x 40 mm)
// Material: PLA / PETG (avoid metal/carbon-fiber filaments — they block 13.56 MHz RF!)
// Layer height: 0.2 mm | Infill: 20% | Supports: NONE required

part = "both"; // "base", "lid", or "both"

// Outer shell dimensions (mm)
outer_l = 82;
outer_w = 56;
base_h  = 28;
wall    = 2.4;
corner_r = 5.0;

// Lid dimensions (mm) — 1.6 mm RF window gives full MIFARE Classic read range
lid_t   = 1.6;
lip_h   = 4.0;
tol     = 0.35;

// Micro-USB rear cutout (centered on -X short end wall; sized for molded plug body)
usb_w = 13.0;
usb_h = 9.0;
usb_z = 6.5;

// RC522 cradle (60 x 40 mm PCB)
rc_l = 60.6;
rc_w = 40.4;

$fn = 48;

module rounded_box(l, w, h, r) {
    hull() {
        for (x = [-l/2 + r, l/2 - r], y = [-w/2 + r, w/2 - r]) {
            translate([x, y, 0]) cylinder(r = r, h = h);
        }
    }
}

module base() {
    difference() {
        rounded_box(outer_l, outer_w, base_h, corner_r);
        // Inner cavity
        translate([0, 0, wall])
            rounded_box(outer_l - 2*wall, outer_w - 2*wall, base_h, max(1.5, corner_r - wall));
        // Rear Micro-USB slot for ESP32 cable
        translate([-outer_l/2 - 1, -usb_w/2, usb_z])
            cube([wall + 2, usb_w, usb_h]);
        // Small status LED pinhole on front-right edge
        translate([outer_l/2 - 10, -outer_w/2 - 1, base_h - 8])
            rotate([-90, 0, 0]) cylinder(d = 3.0, h = wall + 2);
    }
    // 4 internal corner support ledges for lid seating
    ledge_z = base_h - lip_h - 2.0;
    for (sx = [-1, 1], sy = [-1, 1]) {
        translate([sx * (outer_l/2 - wall - 3.0), sy * (outer_w/2 - wall - 3.0), ledge_z])
            cylinder(r = 3.0, h = 2.0);
    }
    // 2 low ESP32 floor rails (PCB rests flat at z = 7.5 mm, Micro-USB centered inside cutout)
    for (sy = [-10, 10]) {
        translate([-outer_l/2 + wall + 3, sy - 1.5, wall])
            cube([52, 3.0, 5.1]);
    }
}

module lid() {
    difference() {
        union() {
            rounded_box(outer_l, outer_w, lid_t, corner_r);
            // Inner friction-fit rim
            translate([0, 0, lid_t])
                difference() {
                    rounded_box(outer_l - 2*wall - 2*tol, outer_w - 2*wall - 2*tol, lip_h, max(1.2, corner_r - wall - tol));
                    translate([0, 0, -0.5])
                        rounded_box(outer_l - 2*wall - 2*tol - 3.2, outer_w - 2*wall - 2*tol - 3.2, lip_h + 1, max(1.0, corner_r - wall - tol - 1.6));
                }
            // RC522 centering rails inside lid (holds antenna flat under 1.6 mm top!)
            for (sy = [-rc_w/2 - 1.2, rc_w/2 + 1.2]) {
                translate([-rc_l/2 + 2, sy - 0.8, lid_t])
                    cube([rc_l - 4, 1.6, 3.6]);
            }
            for (sx = [-rc_l/2 - 1.2, rc_l/2 + 1.2]) {
                translate([sx - 0.8, -rc_w/2 + 2, lid_t])
                    cube([1.6, rc_w - 4, 3.6]);
            }
        }
        // Subtle recessed NFC tap target rings on outer top face (centered over RC522 coil)
        translate([6, 0, -0.1]) {
            for (rad = [6, 11, 16]) {
                difference() {
                    cylinder(r = rad + 0.6, h = 0.55);
                    cylinder(r = rad - 0.6, h = 0.65);
                }
            }
        }
        // USB cable clearance notch in lip on rear wall
        translate([-outer_l/2 - 0.5, -usb_w/2, lid_t])
            cube([wall + 6, usb_w, lip_h + 1]);
    }
}

if (part == "base") base();
else if (part == "lid") lid();
else {
    translate([-outer_l/2 - 6, 0, 0]) base();
    translate([ outer_l/2 + 6, 0, 0]) lid();
}
