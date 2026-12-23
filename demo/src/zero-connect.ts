/**
 * ZERO Connect, the service side: a "ZERO로 인증하기" button in a few lines.
 *
 *   const proof = await zeroConnect({ challenge, accept: ["university"] });
 *   // send proof + challenge to your server: verifyPass(proof, { scope: location.origin, challenge, roots })
 *
 * The wallet popup binds the proof to *this page's origin* (taken from the browser's postMessage
 * event, never from parameters), so a phishing page cannot obtain a proof usable on your site.
 */
import type { PassProof } from "../../sdk/src/index.js";

export interface ConnectRequest {
  challenge: string;
  accept?: string[];
  revealDomain?: boolean;
  maxAgeDays?: number;
  /** where the ZERO wallet is hosted */
  walletUrl?: string;
}

export function zeroConnect(req: ConnectRequest): Promise<PassProof> {
  const walletUrl = new URL(req.walletUrl ?? "http://localhost:5199/connect.html");
  const popup = window.open(walletUrl.href, "zero-connect", "width=440,height=640");
  if (!popup) return Promise.reject(new Error("Popup blocked"));
  return new Promise((resolve, reject) => {
    const onMessage = (ev: MessageEvent) => {
      if (ev.origin !== walletUrl.origin || ev.source !== popup) return;
      const msg = ev.data;
      if (msg?.type === "zero:ready") {
        popup.postMessage({ type: "zero:request", challenge: req.challenge, accept: req.accept, revealDomain: req.revealDomain, maxAgeDays: req.maxAgeDays }, walletUrl.origin);
      } else if (msg?.type === "zero:proof") {
        cleanup();
        resolve(msg.proof);
      } else if (msg?.type === "zero:error") {
        cleanup();
        reject(new Error(msg.error));
      }
    };
    const closed = setInterval(() => popup.closed && (cleanup(), reject(new Error("Cancelled"))), 500);
    const cleanup = () => {
      clearInterval(closed);
      window.removeEventListener("message", onMessage);
    };
    window.addEventListener("message", onMessage);
  });
}
