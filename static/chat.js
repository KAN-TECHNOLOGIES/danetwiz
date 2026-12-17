// Saved conversations. Uses chatLog, appendChat and chatInFlight from index.html.
let conversationId = null, saveQueue = Promise.resolve();
const convList = document.getElementById("convList");
const api = async (url, method = "GET", body) => {
  const r = await fetch(url, {method, headers: {"Content-Type": "application/json"}, body: body && JSON.stringify(body)});
  if (!r.ok) throw new Error("request failed");
  return r.json();
};
async function ensureConversation() {
  if (!conversationId) conversationId = (await api("/api/conversations", "POST", {})).id;
  return conversationId;
}
function saveMessage(content) {  // for replies created in the browser (scan and command results)
  saveQueue = saveQueue.then(async () => api(`/api/conversations/${await ensureConversation()}`, "POST", {content})).then(refreshList).catch(() => {});
}
function emptyHint() {
  chatLog.innerHTML = '<div class="chat-empty">New conversation. Ask about your network.</div>';
}
async function refreshList() {
  const items = await api("/api/conversations");
  convList.replaceChildren(...items.map(item => {
    const row = document.createElement("div");
    row.className = "conv" + (item.id === conversationId ? " active" : "");
    const open = document.createElement("button");
    open.type = "button"; open.textContent = item.title; open.title = item.title;
    open.onclick = () => openConversation(item.id);
    const del = document.createElement("button");
    del.type = "button"; del.className = "conv-del"; del.textContent = "×"; del.setAttribute("aria-label", `Delete ${item.title}`);
    del.onclick = async () => {
      if (chatInFlight || !confirm(`Delete "${item.title}"?`)) return;
      await api(`/api/conversations/${item.id}`, "DELETE");
      if (item.id === conversationId) newConversation();
      refreshList();
    };
    row.append(open, del);
    return row;
  }));
  return items;
}
async function openConversation(id) {
  if (chatInFlight) return;
  const messages = await api(`/api/conversations/${id}`);
  conversationId = id;
  chatLog.replaceChildren();
  messages.forEach(m => appendChat(m.role === "user" ? "user" : "ai", m.content, true));
  if (!messages.length) emptyHint();
  refreshList();
}
function newConversation() {
  if (chatInFlight) return;
  conversationId = null; emptyHint(); refreshList(); chatInput.focus();
}
document.getElementById("newChat").onclick = newConversation;
document.getElementById("toggleLog").onclick = () => document.querySelector(".grid").classList.toggle("log-hidden");
refreshList().then(items => items.length ? openConversation(items[0].id) : emptyHint()).catch(emptyHint);
