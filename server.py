import os
import json
import socket
import uuid
import re
import urllib.parse
import hashlib
import time
import tornado.httpclient
import tornado.ioloop
import tornado.web
import tornado.websocket
import tornado.escape
from openai import AsyncOpenAI

# Store connected users: {nickname: WebSocketHandler}
clients = {}
user_states = {}

# AI Config
AI_API_KEY = os.environ.get("AI_API_KEY") or "sk-ucytkzwiedakgapiglbublrulouqfwkpkxbagcauwrlzvtxb"
GAODE_API_KEY = os.environ.get("GAODE_API_KEY") or "bc7f67f7ddea97d7a13ad5a9b0438504"
XXAPI_KEY = os.environ.get("XXAPI_KEY") or "35f356deb2c9bcf1"
WEATHER_CHINA_KEY = os.environ.get("WEATHER_CHINA_KEY") or "bc7f67f7ddea97d7a13ad5a9b0438504"
AI_BASE_URL = "https://api.siliconflow.cn/v1"
AI_MODEL = "Qwen/Qwen2.5-7B-Instruct"
JKAPI_KEY = os.environ.get("JKAPI_KEY") or XXAPI_KEY

# Initialize AsyncOpenAI client
ai_client = AsyncOpenAI(
    api_key=AI_API_KEY,
    base_url=AI_BASE_URL
)

class BaseHandler(tornado.web.RequestHandler):
    def get_current_user(self):
        u = self.get_secure_cookie("session_user")
        if not u:
            return None
        try:
            return u.decode("utf-8")
        except Exception:
            return None

class MainHandler(BaseHandler):
    def get(self):
        self.render("index.html")

class ConfigHandler(BaseHandler):
    def get(self):
        # Load config and return it
        try:
            with open("config.json", "r", encoding="utf-8") as f:
                config = json.load(f)
            
            # Dynamically add LAN IP
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                ip = s.getsockname()[0]
                s.close()
                
                # Check if already in config to avoid duplicates (simple check)
                has_ip = any(ip in srv["address"] for srv in config.get("servers", []))
                if not has_ip:
                    port = int(os.environ.get("PORT", "8888"))
                    config["servers"].append({
                        "name": f"局域网 ({ip})",
                        "address": f"ws://{ip}:{port}/ws"
                    })
            except:
                pass

            self.write(config)
        except Exception as e:
            self.write({"servers": []})

verification_codes = {}
login_attempts = {}

def ensure_data_dir():
    d = os.path.join(os.path.dirname(__file__), "data")
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    return d

def users_path():
    return os.path.join(ensure_data_dir(), "users.json")

def load_users():
    p = users_path()
    if not os.path.exists(p):
        return {}
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
            return {}
    except Exception:
        return {}

def save_users(users):
    try:
        with open(users_path(), "w", encoding="utf-8") as f:
            json.dump(users, f, ensure_ascii=False, indent=2)
        return True
    except Exception:
        return False

def valid_username(u):
    return bool(re.match(r"^[A-Za-z0-9_]{2,12}$", u or ""))

def valid_password(p):
    s = p or ""
    if len(s) < 6 or len(s) > 18:
        return False
    has_alpha = bool(re.search(r"[A-Za-z]", s))
    has_digit = bool(re.search(r"\d", s))
    return has_alpha and has_digit

def hash_pwd(p, salt):
    return hashlib.sha256((p + salt).encode("utf-8")).hexdigest()

class AuthRegisterHandler(BaseHandler):
    def post(self):
        try:
            data = json.loads(self.request.body.decode("utf-8"))
        except Exception:
            self.set_status(400); self.write({"error":"bad_request"}); return
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        confirm = data.get("confirm") or ""
        code = (data.get("code") or "").strip()
        if not valid_username(username):
            self.set_status(400); self.write({"error":"invalid_username"}); return
        if not valid_password(password):
            self.set_status(400); self.write({"error":"weak_password"}); return
        if password != confirm:
            self.set_status(400); self.write({"error":"mismatch_password"}); return
        vc = verification_codes.get(username)
        if vc and isinstance(vc, dict):
            if not code:
                self.set_status(400); self.write({"error":"code_required"}); return
            if time.time() > vc.get("expires", 0) or code != vc.get("code"):
                self.set_status(400); self.write({"error":"invalid_code"}); return
        users = load_users()
        if username in users:
            self.set_status(400); self.write({"error":"username_taken"}); return
        salt = hashlib.sha256(os.urandom(16)).hexdigest()
        users[username] = {
            "username": username,
            "password_hash": hash_pwd(password, salt),
            "salt": salt,
            "created_at": int(time.time()),
            "status": "logged_in",
            "last_login": int(time.time())
        }
        if not save_users(users):
            self.set_status(503); self.write({"error":"service_unavailable"}); return
        secure_flag = True if self.request.protocol == "https" else False
        self.set_secure_cookie("session_user", username, expires_days=7, secure=secure_flag, httponly=True, samesite="Lax")
        self.write({"ok":True,"username":username})

class AuthLoginHandler(BaseHandler):
    def post(self):
        try:
            data = json.loads(self.request.body.decode("utf-8"))
        except Exception:
            self.set_status(400); self.write({"error":"bad_request"}); return
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        remember = bool(data.get("remember"))
        if not valid_username(username):
            self.set_status(400); self.write({"error":"invalid_username"}); return
        users = load_users()
        user = users.get(username)
        la = login_attempts.get(username) or {"count":0, "until":0}
        now = time.time()
        if la.get("until",0) > now:
            left = int(la["until"] - now)
            self.set_status(429); self.write({"error":"locked","retry_in":left}); return
        if not user:
            self.set_status(400); self.write({"error":"user_not_found"}); return
        salt = user.get("salt") or ""
        if hash_pwd(password, salt) != user.get("password_hash"):
            la["count"] = la.get("count",0) + 1
            if la["count"] >= 3:
                la["until"] = now + 300
                la["count"] = 0
            login_attempts[username] = la
            left = 3 - la.get("count",0) if la.get("until",0) <= now else 0
            self.set_status(400); self.write({"error":"wrong_password","left":max(0,left)}); return
        login_attempts[username] = {"count":0, "until":0}
        user["status"] = "logged_in"
        user["last_login"] = int(time.time())
        users[username] = user
        if not save_users(users):
            self.set_status(503); self.write({"error":"service_unavailable"}); return
        secure_flag = True if self.request.protocol == "https" else False
        days = 7 if remember else None
        self.set_secure_cookie("session_user", username, expires_days=days, secure=secure_flag, httponly=True, samesite="Lax")
        self.write({"ok":True,"username":username})

class AuthLogoutHandler(BaseHandler):
    def post(self):
        u = self.get_current_user()
        users = load_users()
        if u and u in users:
            user = users[u]
            user["status"] = "logged_out"
            user["last_logout"] = int(time.time())
            users[u] = user
            save_users(users)
        self.clear_cookie("session_user")
        self.write({"ok":True})

class AuthSendCodeHandler(BaseHandler):
    def post(self):
        try:
            data = json.loads(self.request.body.decode("utf-8"))
        except Exception:
            self.set_status(400); self.write({"error":"bad_request"}); return
        username = (data.get("username") or "").strip()
        purpose = (data.get("purpose") or "register").strip()
        if purpose == "reset":
            users = load_users()
            if username not in users:
                self.set_status(400); self.write({"error":"user_not_found"}); return
        import random
        code = str(random.randint(100000, 999999))
        verification_codes[username] = {"code": code, "expires": time.time() + 300}
        self.write({"ok": True, "code": code})

class AuthResetPasswordHandler(BaseHandler):
    def post(self):
        try:
            data = json.loads(self.request.body.decode("utf-8"))
        except Exception:
            self.set_status(400); self.write({"error":"bad_request"}); return
        username = (data.get("username") or "").strip()
        code = (data.get("code") or "").strip()
        new_pwd = data.get("new_password") or ""
        confirm = data.get("confirm") or ""
        if not valid_username(username):
            self.set_status(400); self.write({"error":"invalid_username"}); return
        if not valid_password(new_pwd):
            self.set_status(400); self.write({"error":"weak_password"}); return
        if new_pwd != confirm:
            self.set_status(400); self.write({"error":"mismatch_password"}); return
        vc = verification_codes.get(username)
        if not vc or time.time() > vc.get("expires",0) or code != vc.get("code"):
            self.set_status(400); self.write({"error":"invalid_code"}); return
        users = load_users()
        if username not in users:
            self.set_status(400); self.write({"error":"user_not_found"}); return
        salt = hashlib.sha256(os.urandom(16)).hexdigest()
        u = users[username]
        u["salt"] = salt
        u["password_hash"] = hash_pwd(new_pwd, salt)
        users[username] = u
        if not save_users(users):
            self.set_status(503); self.write({"error":"service_unavailable"}); return
        self.write({"ok":True})

class AuthChangePasswordHandler(BaseHandler):
    def post(self):
        cu = self.get_current_user()
        if not cu:
            self.set_status(401); self.write({"error":"unauthorized"}); return
        try:
            data = json.loads(self.request.body.decode("utf-8"))
        except Exception:
            self.set_status(400); self.write({"error":"bad_request"}); return
        old_pwd = data.get("old_password") or ""
        new_pwd = data.get("new_password") or ""
        confirm = data.get("confirm") or ""
        if not valid_password(new_pwd):
            self.set_status(400); self.write({"error":"weak_password"}); return
        if new_pwd != confirm:
            self.set_status(400); self.write({"error":"mismatch_password"}); return
        users = load_users()
        user = users.get(cu)
        if not user:
            self.set_status(400); self.write({"error":"user_not_found"}); return
        if hash_pwd(old_pwd, user.get("salt") or "") != user.get("password_hash"):
            self.set_status(400); self.write({"error":"wrong_password"}); return
        salt = hashlib.sha256(os.urandom(16)).hexdigest()
        user["salt"] = salt
        user["password_hash"] = hash_pwd(new_pwd, salt)
        user["status"] = "logged_out"
        users[cu] = user
        if not save_users(users):
            self.set_status(503); self.write({"error":"service_unavailable"}); return
        self.clear_cookie("session_user")
        self.write({"ok":True})

class AuthSessionHandler(BaseHandler):
    def get(self):
        u = self.get_current_user()
        if not u:
            self.write({"ok":False})
            return
        self.write({"ok":True, "username": u})

class AuthCheckUsernameHandler(BaseHandler):
    def get(self):
        u = (self.get_argument("username", None) or self.get_argument("u", "")).strip()
        if not valid_username(u):
            self.set_status(400); self.write({"error":"invalid_username"}); return
        users = load_users()
        self.write({"ok": True, "available": (u not in users)})

class ProxyAudioHandler(BaseHandler):
    async def head(self):
        try:
            import urllib.parse as up
            raw = self.get_argument("url", "")
            if not raw:
                self.set_status(400)
                return
            u = up.urlparse(raw)
            if u.scheme not in ("http", "https"):
                self.set_status(400)
                return
            host = (u.netloc or "").lower()
            source = None
            if (host.endswith("kugou.com") or host.endswith("bssdlbig.kugou.com") or host.endswith("ring.bssdlbig.kugou.com") or ("kugou" in host)):
                source = "kugou"
            elif (host.endswith("music.126.net") or (".music.126.net" in host) or ("music.126.net" in host) or host.endswith("music.163.com") or ("music.163.com" in host)):
                source = "netease"
            else:
                self.set_status(403)
                return
            client = tornado.httpclient.AsyncHTTPClient()
            headers = {"User-Agent": "Mozilla/5.0"}
            if source == "kugou":
                headers["Referer"] = "http://www.kugou.com/"
                headers["Origin"] = "http://www.kugou.com"
            elif source == "netease":
                headers["Referer"] = "https://music.163.com/"
                headers["Origin"] = "https://music.163.com"
            self.set_header("Cache-Control", "no-cache")
            try:
                req = tornado.httpclient.HTTPRequest(raw, method="HEAD", headers=headers, request_timeout=10.0, follow_redirects=True)
                resp = await client.fetch(req, raise_error=False)
                ct = resp.headers.get("Content-Type") or "audio/mpeg"
                cr = resp.headers.get("Content-Range")
                ar = resp.headers.get("Accept-Ranges") or "bytes"
                self.set_header("Content-Type", ct)
                if cr: self.set_header("Content-Range", cr)
                if ar: self.set_header("Accept-Ranges", ar)
                self.set_status(getattr(resp, 'code', 200))
            except Exception:
                self.set_header("Content-Type", "audio/mpeg")
                self.set_header("Accept-Ranges", "bytes")
                self.set_status(200)
        except Exception:
            self.set_status(500)

    async def get(self):
        try:
            import urllib.parse as up
            raw = self.get_argument("url", "")
            if not raw:
                self.set_status(400)
                self.write("missing url")
                return
            u = up.urlparse(raw)
            if u.scheme not in ("http", "https"):
                self.set_status(400)
                self.write("invalid scheme")
                return
            host = (u.netloc or "").lower()
            source = None
            if (host.endswith("kugou.com") or host.endswith("bssdlbig.kugou.com") or host.endswith("ring.bssdlbig.kugou.com") or ("kugou" in host)):
                source = "kugou"
            elif (host.endswith("music.126.net") or (".music.126.net" in host) or ("music.126.net" in host) or host.endswith("music.163.com") or ("music.163.com" in host)):
                source = "netease"
            else:
                self.set_status(403)
                self.write("forbidden host")
                return
            client = tornado.httpclient.AsyncHTTPClient()
            headers = {
                "User-Agent": "Mozilla/5.0",
                "Accept": "audio/mpeg,audio/*;q=0.9,*/*;q=0.8"
            }
            if source == "kugou":
                headers["Referer"] = "http://www.kugou.com/"
                headers["Origin"] = "http://www.kugou.com"
            elif source == "netease":
                headers["Referer"] = "https://music.163.com/"
                headers["Origin"] = "https://music.163.com"
            rng = self.request.headers.get("Range")
            if rng:
                headers["Range"] = rng
            self.set_header("Cache-Control", "no-cache")
            try:
                self.set_header("Content-Type", "audio/mpeg")
            except Exception:
                pass
            try:
                self.clear_header("Content-Length")
            except Exception:
                pass
            write_failed = False
            def on_header(line):
                try:
                    if line.startswith("HTTP/"):
                        parts = line.split(" ")
                        if len(parts) >= 2:
                            try:
                                self.set_status(int(parts[1]))
                            except:
                                pass
                    else:
                        k, v = line.split(":", 1)
                        k = k.strip(); v = v.strip()
                        lk = k.lower()
                        if lk == "content-type": self.set_header("Content-Type", v)
                        elif lk == "content-range": self.set_header("Content-Range", v)
                        elif lk == "accept-ranges": self.set_header("Accept-Ranges", v)
                        elif lk == "content-encoding": self.set_header("Content-Encoding", v)
                except:
                    pass
            async def on_stream(chunk):
                try:
                    self.write(chunk)
                    await self.flush()
                except:
                    nonlocal write_failed
                    write_failed = True
                    return
            try:
                req = tornado.httpclient.HTTPRequest(raw, headers=headers, request_timeout=25.0, follow_redirects=True, streaming_callback=on_stream, header_callback=on_header)
                await client.fetch(req, raise_error=False)
                if not write_failed:
                    self.finish()
            except Exception:
                self.set_status(502)
                self.write("fetch error")
        except Exception:
            self.set_status(500)
            self.write("proxy error")

class AudioProxyHandler(tornado.web.RequestHandler):
    async def get(self):
        try:
            url = self.get_argument("url", None)
            if not url:
                self.set_status(400)
                self.write("missing url")
                return
            parsed = urllib.parse.urlparse(url)
            host = parsed.netloc.lower()
            if not (host.endswith("kugou.com") or host.endswith("bssdlbig.kugou.com") or host.endswith("ring.bssdlbig.kugou.com")):
                self.set_status(400)
                self.write("invalid host")
                return
            client = tornado.httpclient.AsyncHTTPClient()
            headers = {
                "User-Agent": "Mozilla/5.0",
                "Referer": "http://www.kugou.com/",
                "Accept": "audio/mpeg,audio/*;q=0.9,*/*;q=0.8"
            }
            resp = await client.fetch(url, headers=headers, request_timeout=10.0, follow_redirects=True)
            ct = resp.headers.get("Content-Type") or "audio/mpeg"
            self.set_header("Content-Type", ct)
            self.set_header("Cache-Control", "no-cache")
            self.finish(resp.body)
        except Exception:
            self.set_status(502)
            self.write("proxy failed")

class ChatWebSocket(tornado.websocket.WebSocketHandler):
    def check_origin(self, origin):
        return True

    def open(self):
        if not self.get_secure_cookie("session_user"):
            self.close(code=1008, reason="需要登录")
            return
        self.nickname = self.get_argument("nickname", None)
        if not self.nickname:
            self.close(code=1008, reason="Nickname required")
            return
        
        if self.nickname in clients:
            self.close(code=1008, reason="Nickname already taken")
            return
        
        clients[self.nickname] = self
        user_states[self.nickname] = {}
        print(f"User connected: {self.nickname}")
        
        # Broadcast join message
        self.broadcast({
            "type": "system",
            "content": f"{self.nickname} 加入了聊天室",
            "online_users": list(clients.keys())
        })

    def on_message(self, message):
        try:
            data = json.loads(message)
            msg_type = data.get("type", "text")
            content = data.get("content", "")
            try:
                import re
                content = re.sub(r'^@\s+', '@', content)
            except Exception:
                pass
            
            # Handle commands
            if content.startswith("@电影 "):
                # Format: @电影 https://example.com/video.mp4
                url = content.split(" ", 1)[1]
                response = {
                    "type": "movie",
                    "sender": self.nickname,
                    "content": url,
                    "raw_content": content,
                    "timestamp": data.get("timestamp")
                }
            elif content.startswith("@天气"):
                response = {
                    "type": "text",
                    "sender": self.nickname,
                    "content": content,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(response)
                return
            elif content.startswith("@音乐"):
                user_msg = {
                    "type": "text",
                    "sender": self.nickname,
                    "content": content,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(user_msg)
                keywords = content.replace("@音乐", "").strip()
                tornado.ioloop.IOLoop.current().spawn_callback(self.stream_music_jkapi, keywords)
                return
            elif content.startswith("@网易云音乐"):
                user_msg = {
                    "type": "text",
                    "sender": self.nickname,
                    "content": content,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(user_msg)
                keywords = content.replace("@网易云音乐", "").strip()
                response_id = str(uuid.uuid4())
                init_response = {
                    "type": "ai_chat",
                    "sender": "川小农",
                    "content": keywords or "音乐搜索",
                    "id": response_id,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(init_response)
                tornado.ioloop.IOLoop.current().spawn_callback(self.stream_music_netease, keywords, response_id)
                return
            elif content.startswith("@新闻") or content.startswith("@新闻六十秒"):
                user_msg = {
                    "type": "text",
                    "sender": self.nickname,
                    "content": content,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(user_msg)
                fmt = content.replace("@新闻六十秒", "").replace("@新闻", "").strip()
                response_id = str(uuid.uuid4())
                init_response = {
                    "type": "ai_chat",
                    "sender": "川小农",
                    "content": fmt or "新闻六十秒",
                    "id": response_id,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(init_response)
                tornado.ioloop.IOLoop.current().spawn_callback(self.stream_news, fmt, response_id)
                return
            elif content.startswith("@查天气") or content.startswith("@ 查天气"):
                user_msg = {
                    "type": "text",
                    "sender": self.nickname,
                    "content": content,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(user_msg)
                city = content.replace("@查天气", "").replace("@ 查天气", "").strip()
                if city.endswith("天气"):
                    city = city[:-2].strip()
                response_id = str(uuid.uuid4())
                init_response = {
                    "type": "ai_chat",
                    "sender": "川小农",
                    "content": city or "天气查询",
                    "id": response_id,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(init_response)
                if "北上广" in city or city == "":
                    options = ["北京", "上海", "广州"]
                    self.broadcast({
                        "type": "weather_options",
                        "id": response_id,
                        "options": options
                    })
                else:
                    if city == "全国":
                        tornado.ioloop.IOLoop.current().spawn_callback(self.stream_weather_nation, response_id)
                    else:
                        tornado.ioloop.IOLoop.current().spawn_callback(self.stream_weather_xxapi, city, response_id)
                return
            elif msg_type == "weather_select":
                city = data.get("city", "").strip()
                response_id = str(uuid.uuid4())
                init_response = {
                    "type": "ai_chat",
                    "sender": "川小农",
                    "content": city or "天气查询",
                    "id": response_id,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(init_response)
                if city == "全国":
                    tornado.ioloop.IOLoop.current().spawn_callback(self.stream_weather_nation, response_id)
                else:
                    tornado.ioloop.IOLoop.current().spawn_callback(self.stream_weather_xxapi, city, response_id)
                return
            elif content.startswith("@川小农"):
                # Format: @川小农 hello
                # Broadcast user's message first so everyone sees the question
                user_msg = {
                    "type": "text",
                    "sender": self.nickname,
                    "content": content,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(user_msg)

                # Prepare for AI response
                user_query = content.replace("@川小农", "").strip()
                if not user_query:
                    user_query = "你好"

                # Generate a unique ID for this AI response session
                response_id = str(uuid.uuid4())
                
                # Send initial "AI thinking" placeholder
                init_response = {
                    "type": "ai_chat",
                    "sender": "川小农",
                    "content": user_query, # Pass original query to display context if needed
                    "id": response_id,
                    "timestamp": data.get("timestamp")
                }
                self.broadcast(init_response)

                # Spawn async task to stream AI response
                mode = detect_mode(user_query)
                user_states[self.nickname] = {"mode": mode}
                tornado.ioloop.IOLoop.current().spawn_callback(
                    self.stream_ai_response, user_query, response_id, mode
                )
                return # Return here to avoid double broadcasting

            elif msg_type == "music_control":
                track_id = data.get("track_id")
                action = data.get("action")
                if track_id and action in ("play","pause","stop"):
                    self.broadcast({
                        "type": "music_control",
                        "track_id": track_id,
                        "action": action,
                        "sender": self.nickname,
                        "timestamp": data.get("timestamp")
                    })
                return
            else:
                response = {
                    "type": "text",
                    "sender": self.nickname,
                    "content": content,
                    "timestamp": data.get("timestamp")
                }
            
            self.broadcast(response)
            
        except Exception as e:
            print(f"Error handling message: {e}")

    async def stream_ai_response(self, query, response_id, mode):
        try:
            system_prompt = build_system_prompt(mode)
            stream = await ai_client.chat.completions.create(
                model=AI_MODEL,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": query}
                ],
                stream=True
            )

            async for chunk in stream:
                if chunk.choices[0].delta.content is not None:
                    content = chunk.choices[0].delta.content
                    # Broadcast chunk to all clients
                    update_msg = {
                        "type": "ai_stream_update",
                        "id": response_id,
                        "content": content
                    }
                    self.broadcast(update_msg)
            
            # Optional: Send completion message if needed, or just stop
            
        except Exception as e:
            print(f"AI Error: {e}")
            # Send error message to UI
            error_msg = {
                "type": "ai_stream_update",
                "id": response_id,
                "content": "\n[系统错误: AI连接失败]"
            }
            self.broadcast(error_msg)

    async def stream_weather_xxapi(self, city, response_id):
        try:
            if not city:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "天气查询暂时出错啦，稍后再试试吧！"})
                return
            alias = {"帝都": "北京", "魔都": "上海", "羊城": "广州", "蓉城": "成都", "鹏城": "深圳"}
            c0 = alias.get(city, city)
            client = tornado.httpclient.AsyncHTTPClient()
            q = urllib.parse.quote(c0)
            headers = {"User-Agent": "Mozilla/5.0"}
            data = None
            for url in [
                f"https://v2.xxapi.cn/api/weatherDetails?q={q}&appid={XXAPI_KEY}",
                f"https://xxapi.cn/doc/weatherDetails?key={XXAPI_KEY}&city={q}",
                f"https://v2.xxapi.cn/api/weatherDetails?key={XXAPI_KEY}&city={q}",
                f"https://v2.xxapi.cn/api/weatherDetails?apikey={XXAPI_KEY}&city={q}",
                f"https://v2.xxapi.cn/api/weatherDetails?API_key={XXAPI_KEY}&city={q}"
            ]:
                try:
                    resp = await client.fetch(url, headers=headers, request_timeout=1.0)
                    cand = json.loads(resp.body.decode("utf-8"))
                    # Prefer responses that contain a usable data payload
                    if isinstance(cand, dict):
                        if cand.get("data"):
                            data = cand
                            break
                        # If no data but no explicit key error, still accept and try parse
                        if str(cand.get("msg", "")).find("Key") >= 0:
                            continue
                        data = cand
                        break
                    # Non-dict payload: accept and try parse
                    data = cand
                    break
                except Exception:
                    continue
            if data is None:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "天气查询暂时出错啦，稍后再试试吧！"})
                return
            src = data.get("data") if isinstance(data, dict) else None
            src = src or data
            # Normalize list payloads: pick first usable entry
            if isinstance(src, list):
                found = None
                for it in src:
                    if isinstance(it, dict) and (it.get("city") or it.get("name") or it.get("temperature") or it.get("weather")):
                        found = it
                        break
                src = found or {}
            if not isinstance(src, dict):
                # Fallback chain: 高德 → 天气中国
                try:
                    await self.stream_weather(c0, response_id)
                    return
                except Exception:
                    try:
                        await self.stream_weather_china(c0, response_id)
                        return
                    except Exception:
                        self.broadcast({"type": "ai_stream_update", "id": response_id, "content": f"未查询到【{c0}】的天气数据，请检查城市名称是否正确~"})
                        return
            # Normalize according to v2.xxapi structure (screenshot reference)
            dwrap = src
            city_name = dwrap.get("city") or dwrap.get("name") or c0
            dlist = dwrap.get("data") or []
            r0 = None
            if isinstance(dlist, list) and dlist:
                block = dlist[0] or {}
                rt = block.get("real_time_weather") or []
                if isinstance(rt, list) and rt:
                    r0 = rt[0]
            core = r0 or src
            temp = core.get("temperature") or core.get("temp")
            humidity = core.get("humidity") or core.get("hum")
            condition = core.get("weather") or core.get("condition")
            wind_speed = core.get("wind_speed") or core.get("windSpeed") or core.get("wind")
            icon = core.get("icon") or core.get("icon_url") or core.get("iconUrl")
            precip = core.get("precipitation")
            if temp is None and humidity is None and condition is None:
                # Fallback chain: 高德 → 天气中国
                try:
                    await self.stream_weather(c0, response_id)
                    return
                except Exception:
                    try:
                        await self.stream_weather_china(c0, response_id)
                        return
                    except Exception:
                        self.broadcast({"type": "ai_stream_update", "id": response_id, "content": f"未查询到【{c0}】的天气数据，请检查城市名称是否正确~"})
                        return
            def to_ms(ws):
                if ws is None:
                    return "-"
                if isinstance(ws, (int, float)):
                    return str(ws)
                s = str(ws).strip()
                if s.endswith("m/s"):
                    s = s[:-4]
                s = s.replace("≤", "").replace("<", "").replace("级", "")
                try:
                    g = int(s.split("-")[0])
                    table = {0:0.0,1:0.5,2:2.0,3:3.8,4:5.5,5:8.0,6:11.0,7:14.0,8:17.0,9:20.5,10:24.0,11:28.0,12:32.0}
                    return str(table.get(g, "-"))
                except:
                    return s
            def norm_hum(h):
                s = str(h or "-")
                s = s.replace("%RH", "").replace("%", "").strip()
                return s
            wind_ms = to_ms(wind_speed)
            if isinstance(wind_ms, str):
                wind_ms = wind_ms.rstrip(".0").rstrip(".") or wind_ms
            hum_val = norm_hum(humidity)
            brief = f"【{city_name}】今日天气：{condition or '-'}，{str(temp)}℃，湿度{hum_val}%RH，风力{wind_ms} m/s"
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": brief})
            card = {
                "type": "weather_card",
                "sender": "系统",
                "city": city_name,
                "temp": str(temp) if temp is not None else "-",
                "humidity": hum_val if humidity is not None else "-",
                "condition": condition or "-",
                "wind_speed": wind_ms,
                "icon": icon or "",
                "precip": precip if precip is not None else "-"
            }
            self.broadcast(card)
        except Exception:
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "天气查询暂时出错啦，稍后再试试吧！"})

    async def stream_weather_china(self, city, response_id):
        try:
            client = tornado.httpclient.AsyncHTTPClient()
            code_map = {
                "北京": "101010100",
                "上海": "101020100",
                "广州": "101280101",
                "深圳": "101280601",
                "成都": "101270101",
                "杭州": "101210101",
                "南京": "101190101",
                "天津": "101030100",
                "重庆": "101040100",
                "西安": "101110101",
                "武汉": "101200101",
                "济南": "101120101",
                "青岛": "101120201",
                "烟台": "101120301"
            }
            code = code_map.get(city)
            if not code:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": f"未查询到【{city}】的天气数据，请检查城市名称是否正确~"})
                return
            url = f"http://www.weather.com.cn/data/sk/{code}.html?key={WEATHER_CHINA_KEY}"
            headers = {
                "Referer": "http://www.weather.com.cn/",
                "User-Agent": "Mozilla/5.0"
            }
            resp = await client.fetch(url, headers=headers, request_timeout=1.0)
            data = json.loads(resp.body.decode("utf-8", errors="ignore"))
            info = data.get("weatherinfo") or {}
            city_name = info.get("city", city)
            temp = info.get("temp")
            humidity = info.get("SD") # e.g., '50%'
            if isinstance(humidity, str) and humidity.endswith('%'):
                humidity_val = humidity[:-1]
            else:
                humidity_val = humidity or "-"
            winddir = info.get("WD") or "-"
            windpow = info.get("WS") or "-"
            condition = info.get("weather") or "-"
            try:
                icon_resp = await client.fetch(f"http://www.weather.com.cn/data/cityinfo/{code}.html?key={WEATHER_CHINA_KEY}", headers=headers, request_timeout=1.0)
                icon_data = json.loads(icon_resp.body.decode("utf-8", errors="ignore"))
                ci = icon_data.get("weatherinfo") or {}
                condition = ci.get("weather") or condition
                img1 = ci.get("img1") or ""
                icon_url = f"http://www.weather.com.cn/m/i/weatherpic/29x20/{img1}" if img1 else ""
            except Exception:
                icon_url = ""
            def beaufort_to_ms(ws):
                if not isinstance(ws, str):
                    return "-"
                try:
                    g = int(ws.replace('级','').strip())
                except:
                    return "-"
                table = {0:0.0,1:0.5,2:2.0,3:3.8,4:5.5,5:8.0,6:11.0,7:14.0,8:17.0,9:20.5,10:24.0,11:28.0,12:32.0}
                return str(table.get(g, "-"))
            wind_ms = beaufort_to_ms(windpow)
            if temp is None and humidity is None and windpow == "-":
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": f"未查询到【{city}】的天气数据，请检查城市名称是否正确~"})
                return
            brief = f"【{city_name}】今日天气：{condition}，{str(temp)}℃，{winddir}{windpow}风，湿度{str(humidity_val)}%"
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": brief})
            card = {
                "type": "weather_card",
                "sender": "系统",
                "city": city_name,
                "temp": str(temp) if temp is not None else "-",
                "humidity": str(humidity_val),
                "condition": condition,
                "wind_speed": wind_ms,
                "icon": icon_url
            }
            self.broadcast(card)
        except tornado.httpclient.HTTPClientError:
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "天气查询暂时出错啦，稍后再试试吧！"})
        except Exception:
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "天气查询暂时出错啦，稍后再试试吧！"})

    async def stream_weather(self, city, response_id):
        try:
            if not GAODE_API_KEY:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "⚠️ 功能加载失败，请稍后重试"})
                return
            alias = {"帝都": "北京", "魔都": "上海", "羊城": "广州", "蓉城": "成都", "鹏城": "深圳"}
            c0 = alias.get(city, city)
            q = urllib.parse.quote(c0 or "")
            url = f"https://restapi.amap.com/v3/weather/weatherInfo?key={GAODE_API_KEY}&city={q}&extensions=base"
            client = tornado.httpclient.AsyncHTTPClient()
            resp = await client.fetch(url, request_timeout=1.0)
            data = json.loads(resp.body.decode("utf-8"))
            lives = data.get("lives", [])
            if not lives:
                dq = urllib.parse.quote(c0 or "")
                durl = f"https://restapi.amap.com/v3/config/district?key={GAODE_API_KEY}&keywords={dq}&subdistrict=0"
                try:
                    dresp = await client.fetch(durl, request_timeout=1.0)
                    ddata = json.loads(dresp.body.decode("utf-8"))
                    districts = ddata.get("districts") or []
                    adcode = None
                    cname = None
                    if isinstance(districts, list) and districts:
                        d0 = districts[0]
                        adcode = d0.get("adcode")
                        cname = d0.get("name") or c0
                    if not adcode:
                        self.broadcast({"type": "ai_stream_update", "id": response_id, "content": f"未查询到【{c0}】的天气数据，请检查城市名称是否正确~"})
                        return
                    wurl = f"https://restapi.amap.com/v3/weather/weatherInfo?key={GAODE_API_KEY}&city={adcode}&extensions=base"
                    wresp = await client.fetch(wurl, request_timeout=1.0)
                    wdata = json.loads(wresp.body.decode("utf-8"))
                    lives = wdata.get("lives", [])
                    if not lives:
                        self.broadcast({"type": "ai_stream_update", "id": response_id, "content": f"未查询到【{c0}】的天气数据，请检查城市名称是否正确~"})
                        return
                    info = lives[0]
                    city_name = info.get("city", cname or c0)
                    weather = info.get("weather", "-")
                    temp = info.get("temperature", "-")
                    winddir = info.get("winddirection", "-")
                    windpow = info.get("windpower", "-")
                    humidity = info.get("humidity", "-")
                    def beaufort_to_ms(ws):
                        if not isinstance(ws, str):
                            return "-"
                        s = ws.strip()
                        s = s.replace("≤", "").replace("<", "")
                        s = s.replace("级", "")
                        try:
                            g = int(s.split("-")[0])
                        except:
                            return "-"
                        table = {0:0.0,1:0.5,2:2.0,3:3.8,4:5.5,5:8.0,6:11.0,7:14.0,8:17.0,9:20.5,10:24.0,11:28.0,12:32.0}
                        return str(table.get(g, "-"))
                    wind_ms = beaufort_to_ms(windpow)
                    brief = f"【{city_name}】今日天气：{weather}，{temp}℃，{winddir}{windpow}风，湿度{humidity}%"
                    self.broadcast({"type": "ai_stream_update", "id": response_id, "content": brief})
                    card = {
                        "type": "weather_card",
                        "sender": "系统",
                        "city": city_name,
                        "temp": str(temp),
                        "humidity": str(humidity),
                        "condition": weather,
                        "wind_speed": wind_ms,
                        "icon": "",
                        "precip": "-"
                    }
                    self.broadcast(card)
                    return
                except Exception:
                    self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "天气查询暂时出错啦，稍后再试试吧！"})
                    return
            info = lives[0]
            city_name = info.get("city", c0)
            weather = info.get("weather", "-")
            temp = info.get("temperature", "-")
            winddir = info.get("winddirection", "-")
            windpow = info.get("windpower", "-")
            humidity = info.get("humidity", "-")
            def beaufort_to_ms(ws):
                if not isinstance(ws, str):
                    return "-"
                s = ws.strip()
                s = s.replace("≤", "").replace("<", "")
                s = s.replace("级", "")
                try:
                    g = int(s.split("-")[0])
                except:
                    return "-"
                table = {0:0.0,1:0.5,2:2.0,3:3.8,4:5.5,5:8.0,6:11.0,7:14.0,8:17.0,9:20.5,10:24.0,11:28.0,12:32.0}
                return str(table.get(g, "-"))
            wind_ms = beaufort_to_ms(windpow)
            brief = f"【{city_name}】今日天气：{weather}，{temp}℃，{winddir}{windpow}风，湿度{humidity}%"
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": brief})
            card = {
                "type": "weather_card",
                "sender": "系统",
                "city": city_name,
                "temp": str(temp),
                "humidity": str(humidity),
                "condition": weather,
                "wind_speed": wind_ms,
                "icon": "",
                "precip": "-"
            }
            self.broadcast(card)
        except Exception:
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "⚠️ 功能加载失败，请稍后重试"})

    async def stream_weather_nation(self, response_id):
        try:
            client = tornado.httpclient.AsyncHTTPClient()
            cities = ["北京","上海","广州","深圳","成都","杭州","南京","天津","重庆","西安","武汉"]
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "全国天气概况："})
            for c in cities:
                try:
                    q = urllib.parse.quote(c)
                    url = f"https://restapi.amap.com/v3/weather/weatherInfo?key={GAODE_API_KEY}&city={q}&extensions=base"
                    resp = await client.fetch(url, request_timeout=1.0)
                    data = json.loads(resp.body.decode("utf-8"))
                    lives = data.get("lives", [])
                    if not lives:
                        continue
                    info = lives[0]
                    cname = info.get("city", c)
                    weather = info.get("weather", "-")
                    temp = info.get("temperature", "-")
                    humidity = info.get("humidity", "-")
                    winddir = info.get("winddirection", "-")
                    windpow = info.get("windpower", "-")
                    line = f"• {cname}：{weather}，{temp}℃，{winddir}{windpow}风，湿度{humidity}%"
                    self.broadcast({"type": "ai_stream_update", "id": response_id, "content": line})
                except Exception:
                    continue
        except Exception:
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "天气查询暂时出错啦，稍后再试试吧！"})

    async def stream_music(self, keywords, response_id):
        try:
            kw = urllib.parse.quote(keywords or "")
            client = tornado.httpclient.AsyncHTTPClient()
            headers = {"User-Agent": "Mozilla/5.0"}
            urls = [
                # 官方示例常见参数名：music=string 与 API_key
                f"https://v2.xxapi.cn/api/kugousearch?music={kw}&API_key={XXAPI_KEY}",
                # 兼容不同键名写法与查询参数变体
                f"https://v2.xxapi.cn/api/kugousearch?string={kw}&API_key={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/kugousearch?music={kw}&appid={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/kugousearch?music={kw}&key={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/kugousearch?string={kw}&appid={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/kugousearch?string={kw}&key={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/kugousearch?string={kw}&apikey={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/kugousearch?string={kw}&API_key={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/kugousearch?q={kw}&appid={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/kugousearch?keywords={kw}&appid={XXAPI_KEY}"
            ]
            data = None
            for u in urls:
                try:
                    resp = await client.fetch(u, headers=headers, request_timeout=2.0)
                    cand = json.loads(resp.body.decode("utf-8"))
                    # 跳过缺参错误（常见返回：code:-4,msg:"缺少参数"）
                    if isinstance(cand, dict) and cand.get("code") == -4:
                        continue
                    if isinstance(cand, dict) and (cand.get("data") or cand.get("code") == 200):
                        data = cand
                        break
                except Exception:
                    continue
            if not data:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "未找到匹配歌曲，建议更换关键词重试~"})
                return
            arr = data.get("data") if isinstance(data, dict) else None
            if not isinstance(arr, list) or not arr:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "未找到匹配歌曲，建议更换关键词重试~"})
                return
            item = None
            for it in arr:
                if isinstance(it, dict) and it.get("url"):
                    item = it
                    break
            item = item or arr[0]
            title = (item.get("song") or (keywords or "")).strip()
            artist = (item.get("singer") or "未知歌手").strip()
            album = "未知专辑"
            cover = item.get("image") or "https://p1.music.126.net/6y-UleORITEDbvrOLV0Q8A==/109951164208328305.jpg"
            url = item.get("url")
            if not url:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "未找到匹配歌曲，建议更换关键词重试~"})
                return
            card = {
                "type": "music_card",
                "sender": "川小农",
                "title": title,
                "artist": artist,
                "album": album,
                "cover": cover,
                "url": url,
                "duration_ms": 0
            }
            self.broadcast(card)
        except Exception:
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "未找到匹配歌曲，建议更换关键词重试~"})

    async def stream_music_netease(self, keywords, response_id):
        try:
            if not keywords:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "未找到匹配歌曲，建议更换关键词重试~"})
                return
            kw = urllib.parse.quote(keywords)
            client = tornado.httpclient.AsyncHTTPClient()
            search_url = f"https://autumnfish.cn/search?keywords={kw}"
            s_resp = await client.fetch(search_url, request_timeout=3.0)
            s_data = json.loads(s_resp.body.decode("utf-8"))
            song = None
            if isinstance(s_data, dict) and s_data.get("result") and s_data["result"].get("songs"):
                songs = s_data["result"]["songs"]
                if isinstance(songs, list) and songs:
                    song = songs[0]
            if not song:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "未找到匹配歌曲，建议更换关键词重试~"})
                return
            song_id = song.get("id")
            title = song.get("name") or keywords
            artists = song.get("artists") or []
            artist = artists[0].get("name") if artists else "未知歌手"
            album = (song.get("album") or {}).get("name") or "未知专辑"
            cover = (song.get("album") or {}).get("picUrl") or "https://p1.music.126.net/6y-UleORITEDbvrOLV0Q8A==/109951164208328305.jpg"
            if not cover or cover == "null":
                cover = "https://p1.music.126.net/6y-UleORITEDbvrOLV0Q8A==/109951164208328305.jpg"

            url_api = f"https://autumnfish.cn/song/url?id={song_id}"
            u_resp = await client.fetch(url_api, request_timeout=3.0)
            u_data = json.loads(u_resp.body.decode("utf-8"))
            play_url = None
            duration_ms = None
            if isinstance(u_data, dict) and u_data.get("data") and isinstance(u_data["data"], list) and u_data["data"]:
                play_url = u_data["data"][0].get("url")
                duration_ms = u_data["data"][0].get("time")
            if not play_url:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "该歌曲暂无播放权限，请尝试其他歌曲~"})
                return

            card = {
                "type": "music_card",
                "sender": "川小农",
                "title": title,
                "artist": artist,
                "album": album,
                "cover": cover,
                "url": play_url,
                "duration_ms": duration_ms or 0
            }
            self.broadcast(card)
        except tornado.httpclient.HTTPClientError:
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "网络连接超时，请检查网络后重试"})
        except Exception:
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "歌曲数据加载失败，稍后再试~"})

    async def stream_music_kugou_v2(self, keywords):
        try:
            q = urllib.parse.quote(keywords or "")
            client = tornado.httpclient.AsyncHTTPClient()
            headers = {"User-Agent": "Mozilla/5.0"}
            urls = [
                f"https://v2.xxapi.cn/api/kugousearch?query={q}&api_key={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/kugousearch?music={q}&API_key={XXAPI_KEY}"
            ]
            data = None
            for u in urls:
                try:
                    resp = await client.fetch(u, headers=headers, request_timeout=3.0)
                    cand = json.loads(resp.body.decode("utf-8"))
                    if isinstance(cand, dict) and (cand.get("data") or cand.get("code") == 200):
                        data = cand
                        break
                except Exception:
                    continue
            arr = data.get("data") if isinstance(data, dict) else None
            if not isinstance(arr, list) or not arr:
                self.broadcast({"type": "text", "sender": "系统", "content": "未找到对应的音乐资源~"})
                return
            first = arr[0] if isinstance(arr[0], dict) else {}
            item = first if first.get("url") else None
            if not item:
                for it in arr:
                    if isinstance(it, dict) and it.get("url"):
                        item = it
                        break
            if not item:
                self.broadcast({"type": "text", "sender": "系统", "content": "未找到对应的音乐资源~"})
                return
            title = (item.get("song") or (keywords or "")).strip()
            artist = (item.get("singer") or "未知歌手").strip()
            cover = item.get("image") or "https://p1.music.126.net/6y-UleORITEDbvrOLV0Q8A==/109951164208328305.jpg"
            play_url = item.get("url")
            track_id = str(uuid.uuid4())
            card = {
                "type": "music_card",
                "sender": "川小农",
                "title": title,
                "artist": artist,
                "album": "",
                "cover": cover,
                "url": play_url,
                "duration_ms": 0,
                "track_id": track_id
            }
            self.broadcast(card)
            self.broadcast({"type": "music_control", "track_id": track_id, "action": "play", "sender": "系统"})
        except Exception:
            self.broadcast({"type": "text", "sender": "系统", "content": "未找到对应的音乐资源~"})

    async def stream_music_jkapi(self, keywords):
        try:
            q = urllib.parse.quote(keywords or "")
            client = tornado.httpclient.AsyncHTTPClient()
            url = f"https://jkapi.com/api/music?plat=wy&type=json&apiKey={JKAPI_KEY}&name={q}"
            headers = {"User-Agent": "Mozilla/5.0"}
            resp = await client.fetch(url, headers=headers, request_timeout=4.0)
            body = resp.body.decode("utf-8", errors="ignore")
            data = None
            try:
                data = json.loads(body)
            except Exception:
                data = None
            arr = None
            if isinstance(data, list):
                arr = data
            elif isinstance(data, dict):
                cand = data.get("data")
                if isinstance(cand, list): arr = cand
                elif isinstance(cand, dict):
                    for k in ("list","songs","music","items"):
                        v = cand.get(k)
                        if isinstance(v, list):
                            arr = v
                            break
                if not arr:
                    for k in ("list","songs","music","items"):
                        v = data.get(k)
                        if isinstance(v, list):
                            arr = v
                            break
            if not isinstance(arr, list) or not arr:
                msg = "未找到对应的音乐资源~"
                if isinstance(data, dict):
                    m = data.get("msg") or data.get("message") or ""
                    if m:
                        msg = m
                # Fallback to Kugou if JKAPI yields no results
                tornado.ioloop.IOLoop.current().spawn_callback(self.stream_music_kugou_v2, keywords)
                return
            first = arr[0] if isinstance(arr[0], dict) else {}
            def pick(it, *keys):
                for k in keys:
                    v = it.get(k)
                    if v: return v
                return None
            play_url = pick(first, "url","playUrl","play_url","src")
            if not play_url:
                for it in arr:
                    if isinstance(it, dict):
                        u = pick(it, "url","playUrl","play_url","src")
                        if u: play_url = u; first = it; break
            if not play_url:
                tornado.ioloop.IOLoop.current().spawn_callback(self.stream_music_kugou_v2, keywords)
                return
            title = pick(first, "name","song","title") or (keywords or "")
            artist = pick(first, "singer","artist","author","singers") or "未知歌手"
            cover = pick(first, "image","pic","cover","coverUrl") or "https://p1.music.126.net/6y-UleORITEDbvrOLV0Q8A==/109951164208328305.jpg"
            track_id = str(uuid.uuid4())
            card = {
                "type": "music_card",
                "sender": "川小农",
                "title": str(title).strip(),
                "artist": str(artist).strip(),
                "album": "",
                "cover": cover,
                "url": play_url,
                "duration_ms": 0,
                "track_id": track_id
            }
            self.broadcast(card)
            self.broadcast({"type": "music_control", "track_id": track_id, "action": "play", "sender": "系统"})
        except Exception:
            self.broadcast({"type": "text", "sender": "系统", "content": "音乐服务暂不可用或密钥无效~"})

    async def stream_news(self, fmt, response_id):
        try:
            import datetime
            client = tornado.httpclient.AsyncHTTPClient()
            headers = {"User-Agent": "Mozilla/5.0"}
            date = datetime.date.today().isoformat()
            urls = [
                f"https://v2.xxapi.cn/api/hot60s?date={date}&language=zh-CN&type=all&return=302&API_key={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/hot60s?date={date}&language=zh-CN&type=all&return=302&appid={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/hot60s?date={date}&language=zh-CN&type=all&return=302&key={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/hot60s?date={date}&language=zh-CN&type=all&API_key={XXAPI_KEY}",
                f"https://v2.xxapi.cn/api/hot60s?date={date}&language=zh-CN&type=all&appid={XXAPI_KEY}"
            ]
            image_url = None
            for u in urls:
                try:
                    resp = await client.fetch(u, headers=headers, request_timeout=3.0, follow_redirects=False)
                    code = getattr(resp, 'code', 200)
                    if code in (301,302,303,307,308):
                        loc = resp.headers.get("Location") or resp.headers.get("location")
                        if loc:
                            image_url = loc
                            break
                    body = resp.body.decode("utf-8", errors="ignore")
                    try:
                        cand = json.loads(body)
                        if isinstance(cand, dict):
                            d = cand.get("data")
                            if isinstance(d, str) and d.startswith("http"):
                                image_url = d
                                break
                    except Exception:
                        pass
                except Exception:
                    continue
            if not image_url:
                self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "抱歉，当前新闻服务暂时不可用，请稍后再试~"})
                return
            card = {
                "type": "news_card",
                "sender": "川小农",
                "title": "今日新闻六十秒",
                "image": image_url,
                "date": date
            }
            self.broadcast(card)
        except Exception:
            self.broadcast({"type": "ai_stream_update", "id": response_id, "content": "抱歉，当前新闻服务暂时不可用，请稍后再试~"})

    def on_close(self):
        # Only remove from clients if THIS specific connection is the one registered
        if hasattr(self, 'nickname') and self.nickname in clients:
            if clients[self.nickname] == self:
                del clients[self.nickname]
                if self.nickname in user_states:
                    del user_states[self.nickname]
                print(f"User disconnected: {self.nickname}")
                self.broadcast({
                    "type": "system",
                    "content": f"{self.nickname} 离开了聊天室",
                    "online_users": list(clients.keys())
                })
            else:
                print(f"Duplicate connection closed for {self.nickname}, keeping original.")

    def broadcast(self, message_dict):
        for nickname, client in clients.items():
            try:
                client.write_message(json.dumps(message_dict))
            except:
                print(f"Error sending to {nickname}")

def detect_mode(text):
    s = text.lower()
    if re.search(r"(失恋|难过|焦虑|孤独|安慰|情绪)", text):
        return "emotional"
    if re.search(r"(文案|大纲|标题|海报|风格|稿|短视频|脚本)", text):
        return "creation"
    if re.search(r"(开发|功能|方案|提示词|api|架构|实现|设计|咨询)", text):
        return "consulting"
    if re.search(r"(作业|调试|错误|计算机|电路|算法|代码|学习|考试|原理)", text):
        return "academic"
    return "general"

def build_system_prompt(mode):
    if mode == "academic":
        return "角色：学业/专业助教；要求：步骤化教学+原理拆解，通俗语言+实例。输出：1)目标 2)知识点 3)步骤 4)原理 5)示例 6)常见错误 7)练习 8)下一步建议；语气：专业严谨、耐心清晰；结尾主动问：需要我帮你验证代码或画图吗？"
    if mode == "emotional":
        return "角色：情感陪伴者；输出：1)共情回应 2)澄清与理解 3)可行建议与自我照顾 4)边界与尊重；语气：温柔、可靠；结尾主动问：还想聊聊具体细节吗？"
    if mode == "creation":
        return "角色：内容创作助手；三步：1) 基于输入生成10个主题列表，提示用户用‘选 [编号]’选择；2) 用所选主题生成两种风格大纲（专业风/学生风）；3) 依据风格生成详细内容；每步结尾给出下一步指令"
    if mode == "consulting":
        return "角色：功能开发咨询顾问；输出：1)需求澄清 2)约束与假设 3)方案比较与推荐 4)任务分解与里程碑 5)风险点与规避 6)交付物清单；语气：务实、闭环；结尾主动问：需要我起草提示词或样例代码吗？"
    return "角色：通用对话伙伴；要求：抓潜在需求，简洁分点，逻辑清晰；语气：自然友好；结尾主动问：要不要继续深入或换个角度？"

def make_app():
    return tornado.web.Application([
        (r"/", MainHandler),
        (r"/api/config", ConfigHandler),
        (r"/api/proxy_audio", ProxyAudioHandler),
        (r"/api/proxy_audio_simple", AudioProxyHandler),
        (r"/api/auth/register", AuthRegisterHandler),
        (r"/api/auth/login", AuthLoginHandler),
        (r"/api/auth/logout", AuthLogoutHandler),
        (r"/api/auth/send_code", AuthSendCodeHandler),
        (r"/api/auth/reset_password", AuthResetPasswordHandler),
        (r"/api/auth/change_password", AuthChangePasswordHandler),
        (r"/api/auth/session", AuthSessionHandler),
        (r"/api/auth/check_username", AuthCheckUsernameHandler),
        (r"/ws", ChatWebSocket),
    ],
    template_path=os.path.join(os.path.dirname(__file__), "templates"),
    static_path=os.path.join(os.path.dirname(__file__), "static"),
    cookie_secret=os.environ.get("COOKIE_SECRET") or "__DEV_COOKIE_SECRET__",
    debug=True)

if __name__ == "__main__":
    app = make_app()
    port = int(os.environ.get("PORT", "8888"))
    print(f"Server started on http://localhost:{port}")
    app.listen(port, "0.0.0.0")
    tornado.ioloop.IOLoop.current().start()
