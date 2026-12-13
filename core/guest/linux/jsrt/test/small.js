// The module of guest/jsrt-registry.sh's many small tenants: one
// directory for all of them (each layer loads its own copy), told apart
// by NAME in each tenant's own env= file.
let served = 0;
export default {
  fetch(request, env) {
    served++;
    return new Response(`hello from tenant ${env.NAME}: ${served}\n`);
  },
};
