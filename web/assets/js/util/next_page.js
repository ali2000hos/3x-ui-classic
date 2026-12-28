// The panel page to open after signing in: ?next= as checkLogin wrote it. Anything but a
// plain panel path is ignored, so the login page cannot be used to send someone away.
function nextPage(search) {
  const next = new URLSearchParams(search).get('next') || '';
  return /^panel(\/[A-Za-z0-9_-]+)*\/?$/.test(next) ? next : 'panel/';
}
