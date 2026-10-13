import { promises as fs } from "fs";
import * as path from "path";

const UPLOAD_DIR = "/srv/uploads";
const INVOICE_DIR = "/srv/invoices";

export async function readUpload(name: string): Promise<Buffer> {
  return fs.readFile(path.join(UPLOAD_DIR, name));
}

export async function renderInvoice(id: number): Promise<Buffer> {
  return fs.readFile(path.join(INVOICE_DIR, `${id}.pdf`));
}
