import gdown
import os

url = "https://drive.google.com/drive/folders/1pO1C4meQnGrqewsJ46zJu6FKkXKpiwb-"
output_dir = "models/artifacts/Q1_Final_Methodology_v6"
os.makedirs(output_dir, exist_ok=True)
print(f"Downloading Q1_Final_Methodology_v6 to {output_dir}...")
gdown.download_folder(url=url, output=output_dir, quiet=False, use_cookies=False)
print("Finished downloading Q1_Final_Methodology_v6!")
