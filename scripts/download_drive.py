import gdown
import sys

url = "https://drive.google.com/drive/folders/1fK2t5THbw0AABj1SIpNkYdnuqOzkdGOh"
output_dir = "models/artifacts/drive_all"

print(f"Downloading from {url} to {output_dir}...")
try:
    gdown.download_folder(url=url, output=output_dir, quiet=False, use_cookies=False)
except Exception as e:
    print(f"Exception downloading folder: {e}")
