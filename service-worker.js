self.addEventListener("push", function (event) {
  let data = {};

  try {
    data = event.data ? event.data.json() : {};
  } catch (error) {
    data = {
      body: event.data ? event.data.text() : ""
    };
  }

  const title = data.title || "AREWA BREAKING NEWS";

  const options = {
    body: data.body || "A new update is available.",
    data: {
      url: data.url || "/"
    },
    tag: "arewa-breaking-news",
    renotify: true
  };

  event.waitUntil(
    self.registration.showNotification(title, options)
  );
});


self.addEventListener("notificationclick", function (event) {
  event.notification.close();

  event.waitUntil(
    clients.matchAll({
      type: "window",
      includeUncontrolled: true
    }).then(function (clientList) {

      let targetUrl = "/";

      try {
        const requestedUrl = new URL(
          event.notification.data && event.notification.data.url
            ? event.notification.data.url
            : "/",
          self.location.origin
        );

        if (requestedUrl.origin === self.location.origin) {
          targetUrl = requestedUrl.href;
        }
      } catch (error) {
        targetUrl = "/";
      }

      for (const client of clientList) {
        if (client.url === targetUrl && "focus" in client) {
          return client.focus();
        }
      }

      if (clients.openWindow) {
        return clients.openWindow(targetUrl);
      }
    })
  );
});
