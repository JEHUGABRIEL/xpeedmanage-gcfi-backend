"use strict";

(() => {
  const carousel = document.getElementById("auth-carousel");
  const photos = Array.from(carousel.querySelectorAll("img"));
  const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
  const toggle = document.getElementById("carousel-toggle");
  const count = document.getElementById("carousel-count");
  const announcement = document.getElementById("carousel-announcement");

  let index = 0;
  let visible = false;
  let ready = false;
  let playing = !reducedMotion.matches;
  let hovering = false;
  let timer;
  const automaticViews = new Set(["sign-in", "public-signup", "verify-signup", "complete-signup", "registration"]);
  let automatic = automaticViews.has(document.body.dataset.view);
  let automaticDeadline;

  function showPhoto(next, announce) {
    photos[index].hidden = true;
    index = (next + photos.length) % photos.length;
    photos[index].hidden = false;
    count.textContent = (index + 1) + " / " + photos.length;
    if (announce) {
      announcement.textContent = "Image " + count.textContent + ".";
    }
  }

  function schedule() {
    clearTimeout(timer);
    if (!playing || !visible || hovering || document.hidden) {
      return;
    }
    const delay = automatic ? 2100 : 5500;
    if (automatic) {
      automaticDeadline ??= performance.now() + 4600;
      if (index === photos.length - 1 || performance.now() + delay >= automaticDeadline) {
        return;
      }
    }
    timer = setTimeout(() => {
      if (!automatic || performance.now() < automaticDeadline) {
        showPhoto(index + 1, false);
        schedule();
      }
    }, delay);
  }

  function setPlaying(value) {
    playing = value;
    toggle.textContent = playing ? "Mettre en pause" : "Relancer";
    schedule();
  }

  function move(offset) {
    setPlaying(false);
    showPhoto(index + offset, true);
  }

  document.getElementById("carousel-prev").addEventListener("click", () => move(-1));
  document.getElementById("carousel-next").addEventListener("click", () => move(1));
  toggle.addEventListener("click", () => setPlaying(!playing));

  carousel.addEventListener("focusin", (event) => {
    if (!carousel.contains(event.relatedTarget) && !hovering) {
      setPlaying(false);
    }
  });
  carousel.addEventListener("pointerenter", (event) => {
    hovering = event.pointerType === "mouse";
    schedule();
  });
  carousel.addEventListener("pointerleave", () => {
    hovering = false;
    schedule();
  });

  new MutationObserver(() => {
    const next = automaticViews.has(document.body.dataset.view);
    if (next === automatic) {
      return;
    }
    automatic = next;
    automaticDeadline = undefined;
    if (automatic) {
      showPhoto(0, false);
    }
    schedule();
  }).observe(document.body, { attributes: true, attributeFilter: ["data-view"] });

  document.addEventListener("visibilitychange", schedule);
  reducedMotion.addEventListener("change", (event) => {
    if (event.matches) {
      setPlaying(false);
    }
  });

  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    if (visible && !ready) {
      photos.forEach((photo) => { photo.src = photo.dataset.src; });
      ready = true;
    }
    schedule();
  }).observe(carousel);

  setPlaying(playing);
})();
