const BASE = "https://api.telegram.org";

export interface BotInfo {
  id: number;
  username: string;
}

// The bot token is the customer's, but it only ever lands in the path of a
// request to Telegram: the host is fixed.
export async function getMe(token: string): Promise<BotInfo> {
  const res = await fetch(`${BASE}/bot${token}/getMe`);
  if (!res.ok) throw new Error(`Telegram said ${res.status}`);
  const body = await res.json();
  return body.result as BotInfo;
}

export async function sendMessage(token: string, chatId: number, text: string) {
  await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, text }),
  });
}

export async function deliverWebhook(url: string, payload: unknown) {
  await fetch(url, { method: "POST", body: JSON.stringify(payload) });
}
