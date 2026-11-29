const list = document.getElementById("list");
const hint = document.getElementById("hint");
const q = document.getElementById("q");
let all = [];
let config = { port: 8787, token: "" };

async function loadConfig() {
  const stored = await chrome.storage.local.get(["port", "token"]);
  config.port = stored.port || 8787;
  config.token = stored.token || "";
}

async function api(path) {
  const url = `http://127.0.0.1:${config.port}/api/${path}`;
  const res = await fetch(url, { headers: { "X-Vault-Token": config.token } });
  if (!res.ok) throw new Error(res.status === 401 ? "口令不对，去设置页填 bridge token" : `HTTP ${res.status}`);
  return res.json();
}

function esc(s) {
  return String(s || "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function render(items) {
  list.innerHTML = "";
  for (const item of items) {
    const li = document.createElement("li");
    li.innerHTML = `<div><div class="name">${esc(item.name)}</div>
      <div class="meta">${esc(item.username || "-")}${item.tags.length ? " · " + esc(item.tags.join(",")) : ""}</div></div>`;
    const actions = document.createElement("div");
    const pw = document.createElement("button");
    pw.textContent = "复制";
    pw.onclick = async () => {
      const { value } = await api(`entry/${encodeURIComponent(item.name)}/password`);
      await navigator.clipboard.writeText(value);
      hint.textContent = `已复制 ${item.name} 的口令`;
    };
    actions.appendChild(pw);
    if (item.has_totp) {
      const btn = document.createElement("button");
      btn.className = "totp";
      btn.textContent = "2FA";
      btn.onclick = async () => {
        const { value } = await api(`entry/${encodeURIComponent(item.name)}/totp`);
        btn.textContent = value;
        await navigator.clipboard.writeText(value);
        hint.textContent = `已复制 ${item.name} 的验证码`;
        setTimeout(() => (btn.textContent = "2FA"), 12000);
      };
      actions.appendChild(btn);
    }
    li.appendChild(actions);
    list.appendChild(li);
  }
  if (!items.length) list.innerHTML = '<li class="meta">没有匹配的条目</li>';
}

async function refresh() {
  try {
    const { entries } = await api("entries");
    all = entries;
    const needle = q.value.trim().toLowerCase();
    render(needle ? all.filter(e => JSON.stringify(e).toLowerCase().includes(needle)) : all);
    hint.textContent = `${all.length} 条 · 本机 bridge ${config.port}`;
  } catch (err) {
    hint.textContent = String(err.message || err);
  }
}

q.addEventListener("input", () => {
  const needle = q.value.trim().toLowerCase();
  render(needle ? all.filter(e => JSON.stringify(e).toLowerCase().includes(needle)) : all);
});

loadConfig().then(refresh);
