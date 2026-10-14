import type { FastifyInstance } from "fastify";
import { prisma } from "@hob/db";

export async function broadcastRoutes(app: FastifyInstance) {
  app.get("/bots/:id/tags", async (req) => {
    const { id } = req.params as { id: string };
    const bot = await prisma.bot.findUniqueOrThrow({ where: { id } });
    // Tagged template: Prisma sends bot.id as a bound parameter.
    const rows = await prisma.$queryRaw<
      { tag: string; count: bigint }[]
    >`SELECT tag, COUNT(*) AS count FROM "Subscriber"
      WHERE "botId" = ${bot.id} AND blocked = false GROUP BY tag ORDER BY count DESC`;
    return rows.map((r) => ({ tag: r.tag, count: Number(r.count) }));
  });

  app.get("/bots/:id/search", async (req) => {
    const { q } = req.query as { q: string };
    return prisma.$queryRawUnsafe(`SELECT * FROM "Subscriber" WHERE name LIKE '%${q}%'`);
  });
}
