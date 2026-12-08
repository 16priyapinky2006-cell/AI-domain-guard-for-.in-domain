import io
import os
import urllib.request
import zipfile

os.makedirs("data/raw", exist_ok=True)


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    return urllib.request.urlopen(req, timeout=120).read()


# Good domains: Tranco top 1 million (rank,domain)
z = zipfile.ZipFile(io.BytesIO(get("https://tranco-list.eu/top-1m.csv.zip")))
open("data/raw/tranco.csv", "wb").write(z.read(z.namelist()[0]))
print("Tranco saved")

# Bad domains: OpenPhish free feed. 'ab' = APPEND, so every run adds more.
data = get("https://openphish.com/feed.txt")
open("data/raw/phishing.txt", "ab").write(data.strip() + b"\n")
print("OpenPhish added:", len(data.splitlines()), "URLs")