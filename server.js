const express = require("express");
const cors = require("cors");
const fetch = require("node-fetch");

require("dotenv").config();

const app = express();
app.use(cors());

app.get("/api/vt/:ip", async (req, res) => {
  const { ip } = req.params;
  try {
    const response = await fetch(
      `https://www.virustotal.com/api/v3/ip_addresses/${ip}`,
      {
        headers: {
          "x-apikey": process.env.VT_API_KEY,
        },
      },
    );
    const data = await response.json();
    console.log(JSON.stringify(data, null, 2));
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch VirusTotal data" });
  }
});

app.listen(5000, () => console.log("Proxy server running on port 5000"));
