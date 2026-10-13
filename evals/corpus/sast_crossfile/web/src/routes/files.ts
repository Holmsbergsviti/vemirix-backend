import { Router } from "express";
import { readUpload, renderInvoice } from "../lib/storage";
import { queryParam } from "../lib/params";
import { logger } from "../lib/log";

export const files = Router();

files.get("/uploads/:name", async (req, res) => {
  const body = await readUpload(req.params.name);
  res.type("application/octet-stream").send(body);
});

files.get("/invoices/:id", async (req, res) => {
  const pdf = await renderInvoice(Number(req.params.id));
  res.type("application/pdf").send(pdf);
});

files.get("/preview", async (req, res) => {
  const target = queryParam(req, "url");
  const page = await fetch(target);
  res.json({ status: page.status });
});

files.post("/feedback", (req, res) => {
  logger.info(req.body.message);
  res.sendStatus(204);
});
