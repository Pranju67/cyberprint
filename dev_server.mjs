import { spawn } from "node:child_process";

const port = process.env.PORT || "3000";
const proc = spawn(
  "python3",
  ["-m", "uvicorn", "api.index:app", "--host", "0.0.0.0", "--port", port],
  { stdio: "inherit" }
);

const forwardSignal = (signal) => {
  if (!proc.killed) {
    proc.kill(signal);
  }
};

process.on("SIGINT", () => forwardSignal("SIGINT"));
process.on("SIGTERM", () => forwardSignal("SIGTERM"));

proc.on("exit", (code) => {
  process.exit(code ?? 0);
});
