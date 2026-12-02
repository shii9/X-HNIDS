import urllib.request
import re

url = "https://drive.google.com/drive/folders/1fK2t5THbw0AABj1SIpNkYdnuqOzkdGOh"
req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
with urllib.request.urlopen(req) as resp:
    html = resp.read().decode("utf-8", errors="ignore")

# Find occurrences of file extensions or common words
print("Occurrences of .cbm:", len(re.findall(r'cbm', html, re.I)))
print("Occurrences of .joblib:", len(re.findall(r'joblib', html, re.I)))
print("Occurrences of .json:", len(re.findall(r'json', html, re.I)))
print("Occurrences of .keras:", len(re.findall(r'keras', html, re.I)))
print("Occurrences of .zip:", len(re.findall(r'zip', html, re.I)))
print("Occurrences of .pkl:", len(re.findall(r'pkl', html, re.I)))

# Search for any string ending in extensions
filenames = set(re.findall(r'[\w\-]+\.(?:cbm|joblib|json|keras|zip|pkl|csv|txt|onnx|pt|pth|h5)', html))
print("Filenames found in HTML:", filenames)

# Search for 1FZrkVgNFLT4dJOibZ94Q3xgNN7bLL3o2
print("1FZrkVgNFLT4dJOibZ94Q3xgNN7bLL3o2 in HTML:", "1FZrkVgNFLT4dJOibZ94Q3xgNN7bLL3o2" in html)
