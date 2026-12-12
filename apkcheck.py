import glob, hashlib, sys
from fastapi.testclient import TestClient
from api.main import app
from loguru import logger
logger.remove()
try:
    from androguard.core.apk import APK
except ImportError:
    from androguard.core.bytecodes.apk import APK
folder = sys.argv[1] if len(sys.argv) > 1 else "samples/legit"
c = TestClient(app)
for p in sorted(glob.glob(folder + "/*.apk")):
    name = p.replace("\\", "/").split("/")[-1]
    with open(p, "rb") as f:
        r = c.post("/analyze/apk", files={"file": (name, f, "application/vnd.android.package-archive")})
    print("====", name, "HTTP", r.status_code)
    if r.status_code != 200:
        print(r.text[:300]); continue
    d = r.json()
    print("score:", d["score"], d["level"])
    for x in d["findings"]:
        print("  ", x["rule_id"], x["points"], x["title"])
    try:
        for cert in APK(p).get_certificates():
            print("   cert sha1:", hashlib.sha1(cert.dump()).hexdigest())
    except Exception as e:
        print("   cert check failed:", e)
