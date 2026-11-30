// パスワード・API キーの入力欄の「表示／隠す」。入力欄ごとに、aria-controls の ID で対応付ける。
for (const toggle of document.querySelectorAll<HTMLButtonElement>("[data-key-toggle]")) {
  const key = document.querySelector<HTMLInputElement>(`#${toggle.getAttribute("aria-controls") ?? ""}`);
  if (!key) {
    continue;
  }
  toggle.hidden = false;
  toggle.addEventListener("click", () => {
    const visible = key.type === "password";
    key.type = visible ? "text" : "password";
    toggle.setAttribute("aria-pressed", String(visible));
    toggle.textContent = (visible ? toggle.dataset.hide : toggle.dataset.show) ?? "";
  });
  // 戻る操作で表示状態や入力した値を残さない。
  window.addEventListener("pagehide", () => {
    key.type = "password";
    key.value = "";
    toggle.setAttribute("aria-pressed", "false");
    toggle.textContent = toggle.dataset.show ?? "";
  });
}
window.addEventListener("pageshow", () => {
  for (const form of document.querySelectorAll<HTMLFormElement>("[data-auth-form]")) {
    form.removeAttribute("aria-busy");
  }
});
for (const form of document.querySelectorAll<HTMLFormElement>("[data-auth-form]")) {
  form.addEventListener("submit", (event) => {
    // submitter を無効化すると decision が送信されないため、状態表示だけを変更する。
    (event.currentTarget as HTMLFormElement).setAttribute("aria-busy", "true");
  });
}
