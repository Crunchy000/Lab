// The same flow as examples/declared.py and users.py: log in once per VU,
// then 80% GET /, 20% GET /json then POST /json, with the token.
import http from 'k6/http';
export const options = { vus: 64, duration: __ENV.DURATION || '10s', discardResponseBodies: true };
const base = __ENV.BASE || 'http://127.0.0.1:8090';
let token = null;
export default function () {
  if (token === null) {
    const r = http.post(`${base}/login`, JSON.stringify({ user: `u${__VU}` }),
      { headers: { 'Content-Type': 'application/json' }, responseType: 'text' });
    token = r.json().token;
  }
  const auth = { Authorization: `Bearer ${token}` };
  if (Math.random() < 0.8) {
    http.get(`${base}/`, { headers: auth });
  } else {
    http.get(`${base}/json`, { headers: auth });
    http.post(`${base}/json`, JSON.stringify({ n: 1 }), { headers: { ...auth, 'Content-Type': 'application/json' } });
  }
}
