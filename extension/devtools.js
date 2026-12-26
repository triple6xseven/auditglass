// Register the local panel, not a network listener. The panel attaches its
// completed-response listener only after its own explicit Start click.
chrome.devtools.panels.create("AuditGlass", "", "panel.html");
