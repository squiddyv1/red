// Fetch-based Server-Sent Events.
//
// Native EventSource cannot set an Authorization header, so the live streams
// used to carry the JWT in the URL (?token=...). A reusable session token in a
// URL leaks into browser history, proxy logs and Referer headers. This reader
// sends the bearer token as a header instead and reconnects like EventSource.
import { auth } from "@/lib/auth";

const MAX_EVENT_CHARS = 8 * 1024 * 1024;
const DEFAULT_RETRY_MS = 3000;
const MIN_RETRY_MS = 100;
const MAX_RETRY_MS = 60_000;

// streamUrl picks the backend a stream talks to.
//
// Production (static export / Docker): the Go backend serves the web UI *and*
// the streams on the same port, so a relative URL keeps reverse-proxy deploys
// working. Dev (next dev): the Next.js `/api` rewrite buffers the response, so
// the stream goes straight to the Go backend on :8787 instead.
// Override either default with NEXT_PUBLIC_SSE_BASE ("" forces same-origin).
function streamUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8787`
      : "");
  return `${base}${path}`;
}

// EventParser turns a text/event-stream byte stream into MessageEvents. It
// follows the WHATWG wire format: field lines, blank-line dispatch, CR/LF/CRLF
// line endings (which can straddle chunks), comments, `retry` and `id`.
class EventParser {
  private buffer = "";
  private data: string[] = [];
  private dataChars = 0;
  private eventType: string | null = null;
  private readonly lastID: string;
  private readonly onEvent: (event: MessageEvent) => void;
  private readonly onID: (id: string) => void;
  private readonly onRetry: (ms: number) => void;

  constructor(
    lastID: string,
    onEvent: (event: MessageEvent) => void,
    onID: (id: string) => void,
    onRetry: (ms: number) => void,
  ) {
    this.lastID = lastID;
    this.onEvent = onEvent;
    this.onID = onID;
    this.onRetry = onRetry;
  }

  push(chunk: string): void {
    this.buffer += chunk;
    if (this.buffer.length > MAX_EVENT_CHARS) throw new Error("SSE event too large");
    for (;;) {
      const match = /\r\n|\r|\n/.exec(this.buffer);
      if (!match) return;
      // A trailing CR may be the first half of a CRLF split across chunks.
      if (match[0] === "\r" && match.index === this.buffer.length - 1) return;
      const line = this.buffer.slice(0, match.index);
      this.buffer = this.buffer.slice(match.index + match[0].length);
      this.consumeLine(line);
    }
  }

  private consumeLine(line: string): void {
    if (line === "") {
      this.dispatch();
      return;
    }
    if (line.startsWith(":")) return; // comment / keep-alive ping
    const colon = line.indexOf(":");
    const field = colon < 0 ? line : line.slice(0, colon);
    let value = colon < 0 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    switch (field) {
      case "data":
        this.data.push(value);
        this.dataChars += value.length;
        if (this.dataChars > MAX_EVENT_CHARS) throw new Error("SSE event too large");
        break;
      case "event":
        this.eventType = value === "" ? null : value;
        break;
      case "id":
        if (!value.includes("\0")) this.onID(value);
        break;
      case "retry":
        if (/^\d+$/.test(value)) {
          this.onRetry(Math.min(MAX_RETRY_MS, Math.max(MIN_RETRY_MS, Number(value))));
        }
        break;
    }
  }

  private dispatch(): void {
    const type = this.eventType ?? "message";
    const data = this.data.join("\n");
    this.data = [];
    this.dataChars = 0;
    this.eventType = null;
    if (data !== "") this.onEvent(new MessageEvent(type, { data, lastEventId: this.lastID }));
  }
}

// SSEStream mirrors the parts of EventSource the console uses: onopen,
// onmessage, onerror, addEventListener and close. It keeps the Last-Event-ID
// cursor so a reconnect resumes exactly where the last event was received.
export class SSEStream extends EventTarget {
  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;

  private readonly controller = new AbortController();
  private timer: ReturnType<typeof setTimeout> | undefined;
  private lastEventID: string;
  private retryMs = DEFAULT_RETRY_MS;

  constructor(
    private readonly url: string,
    private readonly getToken: () => string | null,
    private readonly onUnauthorized: () => void,
  ) {
    super();
    this.lastEventID = "";
    void this.connect();
  }

  close(): void {
    clearTimeout(this.timer);
    this.controller.abort();
  }

  private emit(event: Event): void {
    if (this.controller.signal.aborted) return;
    if (event.type === "open") this.onopen?.(event);
    else if (event.type === "error") this.onerror?.(event);
    else if (event.type === "message") this.onmessage?.(event as MessageEvent);
    this.dispatchEvent(event);
  }

  private async connect(): Promise<void> {
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    try {
      const headers: Record<string, string> = { Accept: "text/event-stream" };
      const token = this.getToken();
      if (token) headers.Authorization = `Bearer ${token}`;
      if (this.lastEventID) headers["Last-Event-ID"] = this.lastEventID;
      const response = await fetch(this.url, {
        headers,
        signal: this.controller.signal,
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });

      // 401: the session is gone. Retrying would loop against the login page.
      if (response.status === 401) {
        await response.body?.cancel();
        this.close();
        this.onUnauthorized();
        return;
      }
      // 403/204: the server refused or deliberately answered without a stream.
      // Surface an error once and stop; EventSource would hammer the endpoint.
      if (response.status === 403 || response.status === 204) {
        await response.body?.cancel();
        this.emit(new Event("error"));
        this.close();
        return;
      }
      if (
        !response.ok ||
        !response.headers.get("Content-Type")?.toLowerCase().startsWith("text/event-stream") ||
        !response.body
      ) {
        await response.body?.cancel();
        throw new Error(`SSE connection failed (${response.status})`);
      }

      this.emit(new Event("open"));
      const parser = new EventParser(
        this.lastEventID,
        (event) => this.emit(event),
        (id) => {
          this.lastEventID = id;
        },
        (ms) => {
          this.retryMs = ms;
        },
      );
      const decoder = new TextDecoder();
      reader = response.body.getReader();
      while (!this.controller.signal.aborted) {
        const { done, value } = await reader.read();
        if (done) break;
        parser.push(decoder.decode(value, { stream: true }));
      }
    } catch {
      // Network loss and malformed frames fall through to the retry below.
    } finally {
      await reader?.cancel().catch(() => {
        // A reader that already failed may reject cancellation too.
      });
      reader?.releaseLock();
      if (!this.controller.signal.aborted) {
        this.emit(new Event("error"));
        if (!this.controller.signal.aborted) this.timer = setTimeout(() => void this.connect(), this.retryMs);
      }
    }
  }
}

// openSSE opens a stream with the operator's bearer token. A 401 clears the
// session and sends the browser to the login page, like http() does.
export function openSSE(path: string): SSEStream {
  return new SSEStream(
    streamUrl(path),
    () => auth.getToken(),
    () => {
      auth.clearToken();
      if (typeof window !== "undefined") window.location.href = "/login";
    },
  );
}
