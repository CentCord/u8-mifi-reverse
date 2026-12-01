import http.client, hashlib, re, os, time
HOST="192.168.0.1"
def md5(s): return hashlib.md5(s.encode()).hexdigest()
class API:
    def __init__(self,u="admin",p="admin"):
        self.u,self.p=u,p; self.nonce=None; self.realm="Highwmg"; self.nc=1
    def _conn(self,t=10): return http.client.HTTPConnection(HOST,80,timeout=t)
    def challenge(self):
        c=self._conn(8); c.request("GET","/login.cgi",headers={"Connection":"close"})
        r=c.getresponse(); h=r.getheader("WWW-Authenticate"); r.read(); c.close()
        self.nonce=re.search(r'nonce="([^"]+)"',h).group(1)
        self.realm=re.search(r'realm="([^"]+)"',h).group(1)
        self.nc=1
        return self.nonce
    def _auth(self,method,uri):
        ha1=md5(f"{self.u}:{self.realm}:{self.p}"); ha2=md5(f"{method}:{uri}")
        cn=os.urandom(8).hex(); nc="%08X"%self.nc; self.nc+=1
        resp=md5(f"{ha1}:{self.nonce}:{nc}:{cn}:auth:{ha2}")
        return (f'Digest username="{self.u}", realm="{self.realm}", nonce="{self.nonce}", '
                f'uri="{uri}", response="{resp}", qop=auth, nc={nc}, cnonce="{cn}"')
    def login(self):
        if not self.nonce: self.challenge()
        c=self._conn(8); c.request("GET","/login.cgi",headers={"Connection":"close","Authorization":self._auth("GET","/cgi/protected.cgi")})
        r=c.getresponse(); b=r.read().decode('utf8','replace'); c.close()
        if "UNAUTHORIZED" in b or r.status!=200: self.challenge()
        return b
    def req(self,method,file,body=None):
        if not self.nonce: self.login()
        path=f"/xml_action.cgi?method={method}&module=duster&file={file}"
        c=self._conn(12)
        h={"Connection":"close","Authorization":self._auth("GET" if method=="get" else "POST","/cgi/xml_action.cgi")}
        if body is not None: h["Content-Type"]="text/xml"
        c.request("GET" if method=="get" else "POST",path,body=body,headers=h)
        r=c.getresponse(); b=r.read().decode('utf8','replace'); c.close()
        if "UNAUTHORIZED" in b:
            self.login()
        return r.status,b
if __name__=="__main__":
    a=API(); print("login:",a.login()[:60])
    for f in ["status1","status2","sysinfo","control_telnet","custom_fw","config_save"]:
        try:
            st,b=a.req("get",f); print(f"===== {f} {st} {len(b)}"); print(b[:400])
        except Exception as e: print(f,"EXC",e)
        time.sleep(0.4)
