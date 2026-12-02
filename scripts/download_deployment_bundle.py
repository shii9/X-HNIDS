import gdown
import os

url = "https://drive.google.com/drive/folders/1FZrkVgNFLT4dJOibZ94Q3xgNN7bLL3o2"
output_dir = "models/artifacts/Deployment_Bundle"
os.makedirs(output_dir, exist_ok=True)
print(f"Downloading Deployment_Bundle to {output_dir}...")
gdown.download_folder(url=url, output=output_dir, quiet=False, use_cookies=False)
print("Finished downloading Deployment_Bundle!")
