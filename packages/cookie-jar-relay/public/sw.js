// Cookie Jar approver service worker.
// Every push shows a notification: iOS home-screen web apps must show one for
// each push or lose push permission (plan Phase 0, Web Push), and the spec
// wants no silent pushes. Tapping it opens the decision page.

self.addEventListener("push", (event) => {
  let payload;
  try {
    payload = event.data.json(); // PushNotificationPayload from src/protocol.ts
  } catch (error) {
    payload = { title: "Cookie Jar", body: `A request arrived but could not be read (${error}). Open Cookie Jar.`, url: "/" };
  }
  event.waitUntil(
    self.registration.showNotification(payload.title, {
      body: payload.body,
      data: { url: payload.url },
      // One notification per decision: a re-sent push replaces, not stacks.
      tag: payload.url,
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(self.clients.openWindow(event.notification.data.url));
});
