// i need express to make my server
const express = require("express");

// this creates the app
const app = express();

// server port (if no env port, use 3000)
const PORT = process.env.PORT || 3000;

// this lets my app read JSON from requests
app.use(express.json());

// test route so i can see if server works
app.get("/", (req, res) => {
  // send simple message back
  res.send("E-commerce API is running");
});

// start server and show message in terminal
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
