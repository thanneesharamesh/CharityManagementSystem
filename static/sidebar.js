(() => {
  const sidebar = document.querySelector(".sidebar");
  const layout = document.querySelector(".app-layout");
  if (!sidebar || !layout) {
    return;
  }

  document.documentElement.classList.add("has-sidebar-menu");
  sidebar.id = sidebar.id || "site-navigation";
  sidebar.setAttribute("aria-label", "Main navigation");

  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "sidebar-menu-toggle";
  toggle.setAttribute("aria-controls", sidebar.id);
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-label", "Open navigation menu");
  toggle.title = "Open navigation menu";
  toggle.innerHTML = '<span></span><span></span><span></span>';
  document.body.append(toggle);

  const close = document.createElement("button");
  close.type = "button";
  close.className = "sidebar-close";
  close.setAttribute("aria-label", "Close navigation menu");
  close.title = "Close navigation menu";
  close.textContent = "\u00d7";
  sidebar.prepend(close);

  const backdrop = document.createElement("button");
  backdrop.type = "button";
  backdrop.className = "sidebar-backdrop";
  backdrop.setAttribute("aria-label", "Close navigation menu");
  backdrop.tabIndex = -1;
  document.body.append(backdrop);

  const setOpen = (isOpen, restoreFocus) => {
    sidebar.classList.toggle("is-open", isOpen);
    document.body.classList.toggle("sidebar-menu-open", isOpen);
    sidebar.setAttribute("aria-hidden", String(!isOpen));
    sidebar.inert = !isOpen;
    toggle.setAttribute("aria-expanded", String(isOpen));
    toggle.setAttribute(
      "aria-label",
      isOpen ? "Close navigation menu" : "Open navigation menu"
    );
    toggle.title = isOpen ? "Close navigation menu" : "Open navigation menu";

    if (isOpen) {
      close.focus();
    } else if (restoreFocus) {
      toggle.focus();
    }
  };

  toggle.addEventListener("click", () => setOpen(true, false));
  close.addEventListener("click", () => setOpen(false, true));
  backdrop.addEventListener("click", () => setOpen(false, false));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && sidebar.classList.contains("is-open")) {
      setOpen(false, true);
    }
  });

  setOpen(false, false);
  document.body.classList.add("has-sidebar-menu");
})();
