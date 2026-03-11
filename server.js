const express = require("express");
const db = require("./db");

const app = express();
const PORT = process.env.PORT || 3000;

// read JSON body from requests
app.use(express.json());

// basic test route
app.get("/", (req, res) => {
  res.send("E-commerce API is running");
});

// database connection test route
app.get("/db-test", async (req, res) => {
  try {
    // run simple SQL query
    const result = await db.query("SELECT NOW() AS server_time");

    // send back DB server time
    res.json({
      ok: true,
      time: result.rows[0].server_time,
    });
  } catch (error) {
    // return error if DB fails
    res.status(500).json({
      ok: false,
      message: "Database connection failed",
      error: error.message,
    });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
