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

// パスキーログイン（#421）。サーバーが発行した要求でブラウザーの認証器を呼び、応答をフォームで送る。
const fromBase64Url = (value: string): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const toBase64Url = (value: ArrayBuffer): string =>
  btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
for (const form of document.querySelectorAll<HTMLFormElement>("[data-passkey-options]")) {
  const button = form.querySelector<HTMLButtonElement>("[data-passkey-use]");
  const error = form.querySelector<HTMLElement>("[data-passkey-error]");
  const field = form.querySelector<HTMLInputElement>('input[name="assertion"]');
  if (!button || !error || !field) {
    continue;
  }
  // 戻る操作で表示し直したときは、もう一度押せるようにする。
  window.addEventListener("pageshow", () => {
    button.disabled = false;
  });
  button.addEventListener("click", async () => {
    error.hidden = true;
    button.disabled = true;
    try {
      const options = JSON.parse(form.dataset.passkeyOptions ?? "") as { challenge: string; rpId: string; timeout?: number };
      const credential = (await navigator.credentials.get({
        publicKey: {
          challenge: fromBase64Url(options.challenge),
          rpId: options.rpId,
          timeout: options.timeout,
          userVerification: "required",
        },
      })) as PublicKeyCredential | null;
      if (!credential) {
        throw new Error("no credential");
      }
      const response = credential.response as AuthenticatorAssertionResponse;
      field.value = JSON.stringify({
        id: credential.id,
        rawId: toBase64Url(credential.rawId),
        type: credential.type,
        clientExtensionResults: {},
        response: {
          authenticatorData: toBase64Url(response.authenticatorData),
          clientDataJSON: toBase64Url(response.clientDataJSON),
          signature: toBase64Url(response.signature),
          userHandle: response.userHandle ? toBase64Url(response.userHandle) : null,
        },
      });
      form.requestSubmit();
    } catch {
      // 取り消し・非対応・RP ID が使えないなど。理由は区別せず、もう一度試せるようにする。
      error.hidden = false;
      button.disabled = false;
    }
  });
}
