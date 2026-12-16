"""Select the newest R2 input IPA and require its actual bundle ID before signing."""

import json
import os
import plistlib
import subprocess
from datetime import datetime
from pathlib import Path
from zipfile import ZipFile


def select_latest_ipa(objects, output_key="ios.ipa"):
    candidates = [
        obj for obj in objects
        if str(obj.get("Key", "")).lower().endswith(".ipa")
        and str(obj.get("Key", "")) != output_key
        and int(obj.get("Size", 0)) > 0
    ]
    if not candidates:
        raise ValueError("R2 has no non-empty input IPA (signing output ios.ipa is excluded)")
    def sort_key(obj):
        timestamp = datetime.fromisoformat(str(obj["LastModified"]).replace("Z", "+00:00"))
        return timestamp.timestamp(), str(obj["Key"])
    latest = max(candidates, key=sort_key)
    if any(ord(char) < 32 or ord(char) == 127 for char in latest["Key"]):
        raise ValueError("R2 source key contains control characters")
    return latest


def inspect_ipa(path, expected_bundle):
    with ZipFile(path) as archive:
        infos = [name for name in archive.namelist()
                 if name.startswith("Payload/") and name.count("/") == 2
                 and name.endswith(".app/Info.plist")]
        if len(infos) != 1:
            raise ValueError(f"Expected exactly one root app Info.plist; found {len(infos)}")
        entry = archive.getinfo(infos[0])
        if entry.file_size > 16 * 1024 * 1024:
            raise ValueError("Root Info.plist exceeds the 16 MiB safety limit")
        info = plistlib.loads(archive.read(entry))
    bundle = str(info.get("CFBundleIdentifier") or "").strip()
    if bundle != expected_bundle:
        raise ValueError(f"Newest R2 IPA bundle mismatch: {bundle or 'missing'} != {expected_bundle}; signing stopped")
    return info


def aws_json(*args):
    result = subprocess.run(["aws", *args, "--output", "json", "--no-cli-pager"],
                            check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def main():
    account = os.environ["R2_ACCOUNT_ID"]
    bucket = os.environ.get("R2_BUCKET_NAME", "sky")
    expected = os.environ.get("EXPECTED_BUNDLE_ID", "com.tgc.sky.ios")
    endpoint = f"https://{account}.r2.cloudflarestorage.com"
    # AWS CLI auto-pagination includes every page; do not pass --no-paginate.
    listing = aws_json("s3api", "list-objects-v2", "--bucket", bucket,
                       "--endpoint-url", endpoint)
    selected = select_latest_ipa(listing.get("Contents", []), os.environ.get("OUTPUT_IPA", "ios.ipa"))
    key, size, etag = selected["Key"], int(selected["Size"]), str(selected.get("ETag") or "")
    if not etag:
        raise ValueError("R2 source has no ETag; cannot pin the selected file")
    print(f"Selected newest R2 IPA: {key} ({size} bytes), updated {selected['LastModified']}", flush=True)
    target, partial = Path("source.ipa"), Path("source.ipa.part")
    try:
        # If the object is replaced after listing, fail instead of mixing revisions.
        aws_json("s3api", "get-object", "--bucket", bucket, "--key", key,
                 "--if-match", etag, "--endpoint-url", endpoint, str(partial))
        if partial.stat().st_size != size:
            raise ValueError("Downloaded IPA size does not match the selected R2 object")
        info = inspect_ipa(partial, expected)
        partial.replace(target)
    finally:
        partial.unlink(missing_ok=True)
    values = {"SOURCE_R2_KEY": key, "SOURCE_R2_SIZE": str(size), "SOURCE_R2_ETAG": etag,
              "SOURCE_IPA_BUNDLE_ID": expected}
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as handle:
        for name, value in values.items():
            handle.write(f"{name}={value}\n")
    print(f"Source bundle verified: {expected}; version {info.get('CFBundleVersion', 'unknown')}", flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as handle:
            handle.write(f"\n## R2 source verified\n\n- File: {key}\n- Size: {size} bytes\n"
                         f"- Bundle ID: {expected}\n- Last modified: {selected['LastModified']}\n")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"R2 signing source rejected: {error}") from error
