import express from "express";
import authRouter from "./routes/auth.ts";

const app = express();

app.use(express.json());
app.use("/auth", authRouter);

app.get("/", (req, res) => {
  res.send("Welcome to my Application.");
});

app.listen(8000, () => {
  console.log("Server Started on port 8000");
});
