const settingsBox = document.getElementById("settings");
document.getElementById("openSettings").onclick = () => settingsBox.showModal();
settingsBox.addEventListener("keydown", e => e.stopPropagation());
settingsBox.addEventListener("change", e => {
  const {name} = e.target;
  const value = e.target.type === "checkbox" ? (e.target.checked ? "on" : "off") : e.target.value;
  document.documentElement.dataset[name] = value;
  if (name === "voice" && value === "off" && window.stopVoice) window.stopVoice();
  fetch("/api/settings", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({[name]: value})});
});
