"""
Unit test & Simulator for DLP Watchdog
Tests:
 1. Blocked extension detection (.fbx, .blend, .zip)
 2. Disguised file / Magic byte detection (.fbx disguised as .jpg)
 3. Safe file allowance (.txt, .png without 3D headers)
"""

import os
import sys
import time
import subprocess
import json
from dlp_watchdog import DLPWatchdog, load_config

def test_dlp_detection():
    config = load_config()
    watchdog = DLPWatchdog(config)

    test_dir = os.path.join(os.path.dirname(__file__), "test_files")
    os.makedirs(test_dir, exist_ok=True)

    fbx_file = os.path.join(test_dir, "character_model.fbx")
    blend_file = os.path.join(test_dir, "scene.blend")
    safe_txt = os.path.join(test_dir, "meeting_notes.txt")
    disguised_file = os.path.join(test_dir, "cat_photo.jpg") # actually has FBX header!

    # Create dummy files
    with open(fbx_file, "wb") as f:
        f.write(b"Kaydara FBX Binary  \x00\x1a\x00")

    with open(blend_file, "wb") as f:
        f.write(b"BLENDER_v300")

    with open(safe_txt, "w") as f:
        f.write("Hello, standard text notes.")

    with open(disguised_file, "wb") as f:
        # FBX binary header inside a file named .jpg
        f.write(b"Kaydara FBX Binary  \x00\x1a\x00dummy data")

    print("[TEST 1] Testing normal .fbx file...")
    reason = watchdog.is_violation(fbx_file)
    assert reason is not None and ".fbx" in reason, f"Expected .fbx block, got: {reason}"
    print(f" -> PASSED: {reason}")

    print("[TEST 2] Testing normal .blend file...")
    reason = watchdog.is_violation(blend_file)
    assert reason is not None and ".blend" in reason, f"Expected .blend block, got: {reason}"
    print(f" -> PASSED: {reason}")

    print("[TEST 2B] Testing Rhino .3dm file...")
    rhino_file = os.path.join(test_dir, "product_design.3dm")
    with open(rhino_file, "wb") as f:
        f.write(b"3D Model Geometry, Version 7.0")
    reason = watchdog.is_violation(rhino_file)
    assert reason is not None and ".3dm" in reason, f"Expected .3dm block, got: {reason}"
    print(f" -> PASSED: {reason}")

    print("[TEST 3] Testing safe .txt file...")
    reason = watchdog.is_violation(safe_txt)
    assert reason is None, f"Expected safe file to pass, but got: {reason}"
    print(" -> PASSED: Allowed safe file.")

    print("[TEST 4] Testing disguised file (FBX with .jpg extension)...")
    reason = watchdog.is_violation(disguised_file)
    assert reason is not None and "Kaydara FBX" in reason, f"Expected magic byte detection, got: {reason}"
    print(f" -> PASSED: Disguise thwarted! Detected: {reason}")

    print("[TEST 5] Testing in-flight download with .tdesktop stream (must NOT be blocked)...")
    dl_stream = os.path.join(test_dir, "Telegram Desktop", "received_archive.zip.tdesktop.1a2b3c")
    os.makedirs(os.path.dirname(dl_stream), exist_ok=True)
    with open(dl_stream, "wb") as f:
        f.write(b"PK\x03\x04stream_bytes")
    reason = watchdog.is_violation(dl_stream)
    assert reason is None, f"Expected incoming .tdesktop download to be allowed, but got: {reason}"
    print(" -> PASSED: In-flight .tdesktop download allowed!")

    print("[TEST 6] Testing in-flight download with .part file (must NOT be blocked)...")
    part_file = os.path.join(test_dir, "incoming_character.fbx.part")
    with open(part_file, "wb") as f:
        f.write(b"Kaydara FBX Binary")
    reason = watchdog.is_violation(part_file)
    assert reason is None, f"Expected .part temp file to be allowed, but got: {reason}"
    print(" -> PASSED: Incomplete download (.part) allowed!")

    print("[TEST 7] Testing EVASION LOOPHOLE: Uploading .fbx placed in 'Telegram Desktop' (MUST BE BLOCKED)...")
    loophole_fbx = os.path.join(test_dir, "Telegram Desktop", "stolen_character.fbx")
    with open(loophole_fbx, "wb") as f:
        f.write(b"Kaydara FBX Binary  \x00\x1a\x00asset_data_here")
    reason = watchdog.is_violation(loophole_fbx)
    assert reason is not None and ".fbx" in reason, f"Expected loophole upload to be blocked, but got: {reason}"
    print(f" -> PASSED: Loophole closed! Blocked upload: {reason}")

    print("[TEST 8] Testing EVASION LOOPHOLE: Uploading .zip placed in 'Telegram Desktop' (MUST BE BLOCKED)...")
    loophole_zip = os.path.join(test_dir, "Telegram Desktop", "stolen_archive.zip")
    with open(loophole_zip, "wb") as f:
        f.write(b"PK\x03\x04archive_data_here")
    reason = watchdog.is_violation(loophole_zip)
    assert reason is not None, f"Expected loophole zip upload to be blocked, but got: {reason}"
    print(f" -> PASSED: Loophole closed! Blocked upload: {reason}")

    print("[TEST 9] Testing JUST-IN-TIME EXEMPTION PASS: Active 1-Time Upload Pass...")
    special_fbx = os.path.join(test_dir, "approved_dragon_v1.fbx")
    with open(special_fbx, "wb") as f:
        f.write(b"Kaydara FBX Binary  \x00\x1a\x00dragon_mesh")

    # Add 1-time exemption into watchdog's in-memory active_exemptions
    watchdog.active_exemptions = [{
        "id": 999,
        "target_file": "approved_dragon_v1.fbx",
        "uses_remaining": 1,
        "expires_at": time.time() + 900
    }]

    # First attempt: Pass is active -> Must be ALLOWED!
    mock_pid = 9999
    reason1 = watchdog.is_violation(special_fbx, pid=mock_pid)
    assert reason1 is None, f"Expected upload to be permitted via active pass, but got: {reason1}"
    print(" -> PASSED: Active pass permitted upload (reason is None)!")
    assert watchdog.active_exemptions[0]["uses_remaining"] == 0, "Expected uses_remaining to be 0 after consumption!"

    print("[TEST 10] Testing IN-FLIGHT LONG UPLOAD (Transmission exceeds time limit)...")
    # Simulate time passing beyond the 15-minute window while the file is still transmitting!
    watchdog.active_exemptions[0]["expires_at"] = time.time() - 100  # Expired in past!
    
    # Same process still holds the handle open during network transmission
    reason_in_flight = watchdog.is_violation(special_fbx, pid=mock_pid)
    assert reason_in_flight is None, "Expected in-flight upload to NOT be interrupted even if time expired!"
    print(" -> PASSED: In-flight upload maintained uninterrupted past expiration window!")

    # Simulate Telegram closing the handle upon upload completion
    norm_p = os.path.normpath(special_fbx).lower()
    watchdog.active_in_flight_uploads.discard((mock_pid, norm_p))

    # Second attempt (new handle / second upload attempt): Must be BLOCKED!
    reason2 = watchdog.is_violation(special_fbx, pid=mock_pid)
    assert reason2 is not None and ".fbx" in reason2, f"Expected second upload to be blocked, got: {reason2}"
    print(f" -> PASSED: Handle closed & pass consumed! Second upload attempt blocked: {reason2}")

    print("\n[SUCCESS] All DLP detection tests passed perfectly!\n")

    # Clean up test files
    for fp in [fbx_file, blend_file, safe_txt, disguised_file]:
        try:
            os.remove(fp)
        except Exception:
            pass
    try:
        os.rmdir(test_dir)
    except Exception:
        pass

if __name__ == "__main__":
    test_dlp_detection()

