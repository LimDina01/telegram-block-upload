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
    watchdog.active_in_flight_uploads.pop((mock_pid, norm_p), None)

    # Second attempt (new handle / second upload attempt): Must be BLOCKED!
    reason2 = watchdog.is_violation(special_fbx, pid=mock_pid)
    assert reason2 is not None and ".fbx" in reason2, f"Expected second upload to be blocked, got: {reason2}"
    print(f" -> PASSED: Handle closed & pass consumed! Second upload attempt blocked: {reason2}")

    print("[TEST 11] Testing ALL 3D Dept Formats (3dm, stl, slc, 3mf, obj, fbx, mesh) & Archives...")
    import struct, zipfile
    for ext_name in [".3dm", ".stl", ".slc", ".3mf", ".obj", ".fbx", ".mesh", ".zip", ".rar", ".7z"]:
        p = os.path.join(test_dir, f"asset{ext_name}")
        with open(p, "wb") as f:
            f.write(b"dummy content")
        r = watchdog.is_violation(p)
        assert r is not None, f"Expected {ext_name} to be blocked!"
        os.remove(p)
    print(" -> PASSED: All 7 3D formats and archives blocked!")

    print("[TEST 12] Testing STRICT ANTI-SPOOFING & Genuine Allowed Files...")
    # A. Binary STL disguised as .png and .txt (1 triangle = 84 + 50 = 134 bytes)
    stl_bin = (b"STL Binary Export".ljust(80, b"\x00")) + struct.pack("<I", 1) + (b"\x01" * 50)
    fake_png = os.path.join(test_dir, "stl_as_image.png")
    fake_txt_stl = os.path.join(test_dir, "stl_as_notes.txt")
    with open(fake_png, "wb") as f:
        f.write(stl_bin)
    with open(fake_txt_stl, "wb") as f:
        f.write(stl_bin)
    assert watchdog.is_violation(fake_png) is not None, "Expected Binary STL as .png to block!"
    assert watchdog.is_violation(fake_txt_stl) is not None, "Expected Binary STL as .txt to block!"

    # B. Wavefront OBJ disguised as .txt
    fake_obj_txt = os.path.join(test_dir, "obj_as_notes.txt")
    with open(fake_obj_txt, "w", encoding="utf-8") as f:
        f.write("mtllib hero.mtl\nv 0.1 0.2 0.3\nf 1 2 3\n")
    assert watchdog.is_violation(fake_obj_txt) is not None, "Expected OBJ as .txt to block!"

    # C. Modern Rhino .3dm ("3D Geometry File Format") disguised as .jpg
    fake_3dm_jpg = os.path.join(test_dir, "rhino_as_photo.jpg")
    with open(fake_3dm_jpg, "wb") as f:
        f.write(b"3D Geometry File Format 7.0\x00\x01")
    assert watchdog.is_violation(fake_3dm_jpg) is not None, "Expected Rhino 3DM as .jpg to block!"

    # D. .3mf disguised as .docx + hidden .stl inside .docx
    fake_3mf_docx = os.path.join(test_dir, "model_as_word.docx")
    with zipfile.ZipFile(fake_3mf_docx, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("3D/3dmodel.model", "<model/>")
    assert watchdog.is_violation(fake_3mf_docx) is not None, "Expected .3mf as .docx to block!"

    hidden_stl_docx = os.path.join(test_dir, "sneaky_embed.docx")
    with zipfile.ZipFile(hidden_stl_docx, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr("word/embeddings/part.stl", "solid x\n")
    assert watchdog.is_violation(hidden_stl_docx) is not None, "Expected .stl inside .docx to block!"

    # E. Genuine allowed PNG, PDF, DOCX, XLSX must PASS!
    real_png = os.path.join(test_dir, "real.png")
    with open(real_png, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    assert watchdog.is_violation(real_png) is None, "Real PNG should pass!"

    real_pdf = os.path.join(test_dir, "real.pdf")
    with open(real_pdf, "wb") as f:
        f.write(b"%PDF-1.7\n1 0 obj")
    assert watchdog.is_violation(real_pdf) is None, "Real PDF should pass!"

    real_docx = os.path.join(test_dir, "real.docx")
    with zipfile.ZipFile(real_docx, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
    assert watchdog.is_violation(real_docx) is None, "Real DOCX should pass!"

    for fp in [fake_png, fake_txt_stl, fake_obj_txt, fake_3dm_jpg, fake_3mf_docx, hidden_stl_docx, real_png, real_pdf, real_docx]:
        os.remove(fp)
    print(" -> PASSED: Strict anti-spoofing blocks disguised 3D files & allows genuine docs!")

    print("[TEST 13] Testing 1-TIME PASS PREVIEW-TO-SEND, NO-RESEND, & FILE-SWAP PROTECTION...")
    preview_3dm = os.path.join(test_dir, "ring_preview.3dm")
    other_zip = os.path.join(test_dir, "other_unapproved.zip")
    with open(preview_3dm, "wb") as f:
        f.write(b"3D Geometry File Format 7.0")
    with open(other_zip, "wb") as f:
        f.write(b"PK\x03\x04zipdata")
    watchdog.active_exemptions = [{
        "id": 1001,
        "hostname": watchdog.hostname,
        "target_file": "ring_preview.3dm",
        "allowed_uses": 1,
        "uses_remaining": 1,
        "expires_at": time.time() + 900,
        "status": "ACTIVE",
    }]
    # 1. User drops file -> Preview opens (burns pass, enters PREVIEW_WAITING) -> preview handle closes
    assert watchdog.is_violation(preview_3dm, pid=mock_pid) is None
    assert watchdog.active_exemptions[0]["uses_remaining"] == 0
    watchdog.scan_cycle()  # marks saw_closed = True
    norm_prev = os.path.normpath(preview_3dm).lower()
    assert watchdog.active_in_flight_uploads[(mock_pid, norm_prev)]["saw_closed"] is True

    # 2. User sits on popup then clicks Send -> transitions PREVIEW_WAITING -> SENDING (permitted!)
    assert watchdog.is_violation(preview_3dm, pid=mock_pid) is None, "Send after Preview must pass!"
    assert watchdog.active_in_flight_uploads[(mock_pid, norm_prev)]["stage"] == "SENDING"

    # 3. Upload finishes & handle closes -> scan_cycle marks sending_saw_closed = True
    watchdog.scan_cycle()
    # Immediately trying to send the SAME file a 2nd time MUST BLOCK!
    assert watchdog.is_violation(preview_3dm, pid=mock_pid) is not None, "2nd send of same file MUST block!"
    # Different blocked file MUST block!
    assert watchdog.is_violation(other_zip, pid=mock_pid) is not None, "Other file must still block!"

    # 4. File-swap / rename attack: employee authorizes file A, then renames file B to match filename!
    watchdog.active_exemptions = [{
        "id": 1002,
        "hostname": watchdog.hostname,
        "target_file": "ring_preview.3dm",
        "allowed_uses": 1,
        "uses_remaining": 1,
        "expires_at": time.time() + 900,
        "status": "ACTIVE",
    }]
    assert watchdog.is_violation(preview_3dm, pid=mock_pid) is None
    watchdog.scan_cycle()
    # Overwrite/rename a different file onto ring_preview.3dm!
    with open(preview_3dm, "wb") as f:
        f.write(b"DIFFERENT_STOLEN_3D_MODEL_SWAPPED_IN")
    swap_res = watchdog.is_violation(preview_3dm, pid=mock_pid)
    assert swap_res is not None and "swapped" in swap_res.lower(), f"Expected swap block, got: {swap_res}"

    os.remove(preview_3dm)
    os.remove(other_zip)
    print(" -> PASSED: Preview-to-Send works, 2nd send blocks immediately, & file-swap blocks!")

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

