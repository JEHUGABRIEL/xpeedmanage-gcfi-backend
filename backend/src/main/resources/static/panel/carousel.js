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
  let signIn = document.body.dataset.view === "sign-in";
  let signInDeadline;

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
    const delay = signIn ? 2100 : 5500;
    if (signIn) {
      signInDeadline ??= performance.now() + 4600;
      if (index === photos.length - 1 || performance.now() + delay >= signInDeadline) {
        return;
      }
    }
    timer = setTimeout(() => {
      if (!signIn || performance.now() < signInDeadline) {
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
    const next = document.body.dataset.view === "sign-in";
    if (next === signIn) {
      return;
    }
    signIn = next;
    signInDeadline = undefined;
    if (signIn) {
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
