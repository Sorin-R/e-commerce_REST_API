// load env variables from .env
require("dotenv").config();

// import Pool from pg
const { Pool } = require("pg");

// create postgres connection pool
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

// helper function for running sql queries
const query = (text, params) => pool.query(text, params);

// export for use in other files
module.exports = { pool, query };
