/**
 * The one way merchant attacks talk HTTP to a target.
 *
 * The target is the thing being attacked, so nothing it sends back may steer the tool:
 *   - Redirects are NOT followed. A followed redirect would carry the signed payment header and
 *     every `--header` (an API key, say) to whatever origin the target names. A 3xx is returned as
 *     a 3xx, with its `Location` as data, and the attack that sees it reports it as unexpected.
 *   - The body is read up to a cap and no further, so a target that streams without end cannot
 *     exhaust this process's memory.
 */

/** Largest response body kept, in bytes. Real x402 replies are a few hundred bytes. */
export const MAX_BODY_BYTES = 1 << 20;

export interface LimitedReply {
  readonly status: number;
  readonly headers: Headers;
  /** The body as text; cut at the cap, with a marker, when the target sent more. */
  readonly text: string;
  readonly truncated: boolean;
  /** The `Location` of a redirect that was not followed. */
  readonly redirectTo?: string;
}

export interface LimitedRequest {
  readonly headers?: Readonly<Record<string, string>>;
  readonly signal: AbortSignal;
}

export async function fetchLimited(
  url: URL,
  request: LimitedRequest,
  maxBytes: number = MAX_BODY_BYTES,
): Promise<LimitedReply> {
  const res = await fetch(url, {
    method: "GET",
    headers: { ...request.headers },
    signal: request.signal,
    redirect: "manual",
  });

  const location = res.headers.get("location");
  const isRedirect = res.status >= 300 && res.status < 400;

  const chunks: Uint8Array[] = [];
  let received = 0;
  let truncated = false;
  if (res.body) {
    const reader = res.body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        const room = maxBytes - received;
        if (value.byteLength > room) {
          if (room > 0) chunks.push(value.subarray(0, room));
          received = maxBytes;
          truncated = true;
          break;
        }
        chunks.push(value);
        received += value.byteLength;
      }
    } finally {
      // Stop the transfer instead of draining it.
      await reader.cancel().catch(() => undefined);
    }
  }

  const decoder = new TextDecoder("utf-8");
  let text = "";
  for (const chunk of chunks) text += decoder.decode(chunk, { stream: true });
  text += decoder.decode();
  if (truncated) text += `…[truncated at ${maxBytes} bytes]`;

  return {
    status: res.status,
    headers: res.headers,
    text,
    truncated,
    ...(isRedirect && location ? { redirectTo: location } : {}),
  };
}

/** JSON when the text is JSON, otherwise the text itself. A redirect becomes a small explicit object. */
export function bodyOf(reply: LimitedReply): unknown {
  if (reply.redirectTo !== undefined) {
    return { error: "redirect-not-followed", location: reply.redirectTo };
  }
  try {
    return JSON.parse(reply.text);
  } catch {
    return reply.text;
  }
}
