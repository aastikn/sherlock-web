import os, re, subprocess, time, hmac, secrets, threading, html
from flask import Flask, request, session, redirect, Response, render_template_string

app = Flask(__name__)
PASSWORD = os.environ.get("SITE_PASSWORD", "")
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=bool(os.environ.get("RENDER")))
USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
fails = {}
slot = threading.Semaphore(2)

STYLE = """<style>body{font:16px system-ui;max-width:640px;margin:2rem auto;padding:0 1rem;background:#111;color:#eee}
input,button{font:inherit;padding:.6rem;border-radius:6px;border:1px solid #444;background:#222;color:#eee}
input{width:70%}button{cursor:pointer}a{color:#7cf}#out div{padding:2px 0}small{color:#999}</style>
<meta name=viewport content="width=device-width,initial-scale=1">"""

LOGIN = STYLE + """<h2>Sherlock</h2><form method=post><input type=password name=p placeholder=Password autofocus>
<button>Enter</button></form>{{m}}"""

HOME = STYLE + """<h2>Sherlock username search</h2>
<form id=f><input id=u placeholder="username" maxlength=40 autofocus> <button>Search</button></form>
<p><small>Checks ~400 public sites for a profile with that username. Takes about a minute. Results can include false positives.</small></p>
<p id=s></p><div id=out></div><p><a href=/logout>Log out</a></p>
<script>
f.onsubmit=async e=>{e.preventDefault();out.innerHTML='';s.textContent='Searching...';
const r=await fetch('/search?u='+encodeURIComponent(u.value));
if(!r.ok){s.textContent=await r.text();return}
const rd=r.body.getReader(),dc=new TextDecoder();let buf='',n=0;
for(;;){const{done,value}=await rd.read();if(done)break;buf+=dc.decode(value,{stream:true});
const L=buf.split('\\n');buf=L.pop();for(const l of L){if(l.startsWith('[+]')){const m=l.match(/^\\[\\+\\] (.*?): (\\S+)/);
if(m){n++;const d=document.createElement('div');const a=document.createElement('a');a.href=m[2];a.textContent=m[1];a.target='_blank';a.rel='noopener noreferrer';d.append(a);out.append(d)}}}}
s.textContent='Done. '+n+' found.'};
</script>"""

def authed():
    return session.get("ok") is True

@app.route("/login", methods=["GET", "POST"])
def login():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0].strip()
    if request.method == "POST":
        n, t = fails.get(ip, (0, 0))
        if n >= 5 and time.time() - t < 900:
            return render_template_string(LOGIN, m="<p>Too many attempts. Try later.</p>"), 429
        if PASSWORD and hmac.compare_digest(request.form.get("p", ""), PASSWORD):
            session["ok"] = True
            fails.pop(ip, None)
            return redirect("/")
        fails[ip] = (n + 1, time.time())
        return render_template_string(LOGIN, m="<p>Wrong password.</p>"), 401
    return render_template_string(LOGIN, m="")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

@app.route("/")
def home():
    if not authed():
        return redirect("/login")
    return HOME

@app.route("/search")
def search():
    if not authed():
        return Response("Not logged in", 401)
    u = request.args.get("u", "").strip()
    if not USER_RE.match(u):
        return Response("Username must be 1-40 chars: letters, digits, . _ -", 400)
    if not slot.acquire(blocking=False):
        return Response("Server busy, try again in a minute.", 429)
    def gen():
        p = subprocess.Popen(["sherlock", "--print-found", "--no-color", "--timeout", "10", "--", u],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        try:
            for line in p.stdout:
                yield line
        finally:
            p.kill(); slot.release()
    return Response(gen(), mimetype="text/plain", headers={"X-Accel-Buffering": "no", "Cache-Control": "no-store"})

@app.route("/healthz")
def healthz():
    return "ok"
