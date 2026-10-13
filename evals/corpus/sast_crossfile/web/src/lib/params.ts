import type { Request } from "express";

export const queryParam = (req: Request, key: string) => String(req.query[key] ?? "");
