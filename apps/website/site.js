const button = document.getElementById("copy");
const status = document.getElementById("copy-status");
const commands = document.getElementById("commands");

button?.addEventListener("click", async () => {
  try {
    if (!navigator.clipboard || !commands?.textContent) throw new Error("Clipboard unavailable");
    await navigator.clipboard.writeText(commands.textContent);
    if (status) status.textContent = "Commands copied.";
  } catch {
    if (status) status.textContent = "Clipboard unavailable. Select and copy the commands manually.";
  }
});
