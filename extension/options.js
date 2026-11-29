const port = document.getElementById("port");
const token = document.getElementById("token");
chrome.storage.local.get(["port", "token"]).then(v => {
  port.value = v.port || 8787;
  token.value = v.token || "";
});
document.getElementById("save").onclick = async () => {
  await chrome.storage.local.set({ port: Number(port.value) || 8787, token: token.value.trim() });
  document.getElementById("save").textContent = "已保存 ✓";
};
