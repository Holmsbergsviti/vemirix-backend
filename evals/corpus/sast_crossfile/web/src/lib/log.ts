import { promises as fs } from "fs";

const LOG_FILE = "/var/log/web/app.log";

export const logger = {
  async info(message: string) {
    await fs.appendFile(LOG_FILE, `${new Date().toISOString()} ${message}\n`);
  },
};
