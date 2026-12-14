(function () {
  var form = document.getElementById("pw-form");
  if (!form) return;
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var msg = document.getElementById("pw-msg");
    var data = {
      csrf_token: form.csrf_token.value,
      current_password: form.current_password.value,
      new_password: form.new_password.value
    };
    fetch("/api/me/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
      credentials: "same-origin"
    })
      .then(function (res) {
        return res.json().then(function (body) {
          if (!res.ok) throw new Error(body.detail || "Update failed");
          msg.textContent = "Password updated.";
          form.reset();
        });
      })
      .catch(function (err) {
        msg.textContent = err.message || "Update failed";
      });
  });
})();
