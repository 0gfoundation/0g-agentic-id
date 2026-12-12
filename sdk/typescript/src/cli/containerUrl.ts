/** Build a container URL from a sandbox id + proxy host, matching the
 *  attestor's build_agent_url scheme rule: a bare host (a TLS domain like
 *  art.0g.ai) is https; a host:port (dev IP behind plain-HTTP nginx) is
 *  http. Writing http:// for a bare domain hits :80, which prod nginx
 *  doesn't serve — "running but unreachable". Only used as a fallback when
 *  the attestor didn't hand back a `url`. */
export function containerUrl(sandboxId: string, proxy: string): string {
  return proxy.includes(':')
    ? `http://8080-${sandboxId}.${proxy}`
    : `https://8080-${sandboxId}.${proxy}`;
}
