import knexFactory from "knex";
import { Pool } from "pg";

export const pool = new Pool({ connectionString: process.env.DATABASE_URL });
export const knex = knexFactory({ client: "pg", connection: process.env.DATABASE_URL });
