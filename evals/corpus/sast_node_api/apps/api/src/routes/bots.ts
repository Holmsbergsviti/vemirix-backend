import type { FastifyInstance } from "fastify";
import { prisma } from "@hob/db";
import { deliverWebhook, getMe, sendMessage } from "../lib/telegram";

export async function botRoutes(app: FastifyInstance) {
  app.post("/bots", async (req) => {
    const { token } = req.body as { token: string };
    const me = await getMe(token);
    return prisma.bot.create({ data: { token, username: me.username } });
  });

  app.post("/bots/:id/test", async (req) => {
    const { token, chatId } = req.body as { token: string; chatId: number };
    await sendMessage(token, chatId, "It works");
    return { ok: true };
  });

  app.post("/bots/:id/webhook-test", async (req) => {
    const { url } = req.body as { url: string };
    await deliverWebhook(url, { ping: true });
    return { ok: true };
  });
}
