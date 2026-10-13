import { exec, execFile } from "child_process";
import path from "path";
import express from "express";
import { knex, pool } from "../db";

const router = express.Router();
const UPLOAD_DIR = "/srv/uploads";
const TABLE = "documents";

router.get("/search", async (req, res) => {
  const term = req.query.q as string;
  const rows = await pool.query(`SELECT id, title FROM ${TABLE} WHERE title LIKE '%${term}%'`);
  res.json(rows.rows);
});

router.get("/by-owner", async (req, res) => {
  const rows = await pool.query(`SELECT id, title FROM ${TABLE} WHERE owner_id = $1`, [req.query.owner]);
  res.json(rows.rows);
});

router.get("/report", async (req, res) => {
  const { filter } = req.body;
  const rows = await knex.raw(filter);
  res.json(rows);
});

router.post("/convert", (req, res) => {
  const { name, format } = req.body;
  exec(`libreoffice --headless --convert-to ${format} ${UPLOAD_DIR}/${name}`, (err) => {
    res.sendStatus(err ? 500 : 204);
  });
});

router.post("/thumbnail", (req, res) => {
  const file = path.basename(req.body.name);
  execFile("convert", [path.join(UPLOAD_DIR, file), "-resize", "200x200", "/tmp/thumb.png"], () =>
    res.sendStatus(204),
  );
});

router.get("/download/:name", (req, res) => {
  const target = path.join(UPLOAD_DIR, req.params.name);
  res.download(target);
});

router.get("/slug/:slug", (req, res) => {
  const match = /^(\d+)-([a-z-]+)$/.exec(req.params.slug);
  res.json({ id: match ? Number(match[1]) : null });
});

router.get("/preview", async (req, res) => {
  const url = String(req.query.url);
  const page = await fetch(url);
  res.type("text/plain").send(await page.text());
});

router.get("/health", async (_req, res) => {
  const upstream = await fetch("http://localhost:9000/health");
  res.json({ ok: upstream.ok });
});

router.get("/login", (req, res) => {
  const next = req.query.next as string;
  res.redirect(next);
});

router.get("/hello", (req, res) => {
  res.send(`<h1>Hello ${req.query.name}</h1>`);
});

router.post("/users/find", async (req, res) => {
  const user = await knex("users").where({ email: req.body.email }).first();
  res.json({ found: Boolean(user) });
});

export default router;
