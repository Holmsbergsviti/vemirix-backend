import Fastify from "fastify";
import jwt from "@fastify/jwt";
import { botRoutes } from "./routes/bots";
import { broadcastRoutes } from "./routes/broadcasts";

const app = Fastify({ logger: true });

const port = Number(process.env.PORT || "3000");
const sentryDsn = process.env.SENTRY_DSN || "";
const jwtSecret = process.env.JWT_SECRET || "dev_secret_change_me";

app.register(jwt, { secret: jwtSecret });
app.register(botRoutes);
app.register(broadcastRoutes);

app.listen({ port, host: "0.0.0.0" }).then(() => {
  if (sentryDsn) app.log.info("Sentry enabled");
});
