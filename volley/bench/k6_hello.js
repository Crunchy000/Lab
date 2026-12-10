import http from 'k6/http';
export const options = { vus: 64, duration: __ENV.DURATION || '10s', discardResponseBodies: true };
const base = __ENV.BASE || 'http://127.0.0.1:8090';
export default function () { http.get(`${base}/`); }
