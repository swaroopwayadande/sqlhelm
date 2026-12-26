(() => {
  'use strict';

  const doc = document;

  /* ------------------------------------------------------------------ */
  /* Header state, mobile navigation, and active section highlighting   */
  /* ------------------------------------------------------------------ */

  const header = doc.querySelector('.site-header');
  const mobileNav = doc.querySelector('.mobile-nav');
  const navLinks = Array.from(doc.querySelectorAll('.nav-link'));
  const sections = navLinks
    .map((link) => link.getAttribute('href'))
    .filter((href, index, all) => href && href.startsWith('#') && all.indexOf(href) === index)
    .map((href) => doc.querySelector(href))
    .filter(Boolean);

  let ticking = false;

  const updateOnScroll = () => {
    ticking = false;

    if (header) {
      header.classList.toggle('is-scrolled', window.scrollY > 8);
    }

    if (sections.length) {
      const probe = window.scrollY + (header ? header.offsetHeight : 0) + 140;
      let currentSection = '';

      for (const section of sections) {
        const top = section.getBoundingClientRect().top + window.scrollY;
        if (top <= probe) {
          currentSection = section.id;
        }
      }

      const nearBottom =
        window.innerHeight + window.scrollY >= doc.documentElement.scrollHeight - 4;
      if (nearBottom) {
        currentSection = sections[sections.length - 1].id;
      }

      for (const link of navLinks) {
        const isActive = link.getAttribute('href') === '#' + currentSection;
        link.classList.toggle('is-active', isActive);
        if (isActive) {
          link.setAttribute('aria-current', 'location');
        } else {
          link.removeAttribute('aria-current');
        }
      }
    }
  };

  const requestScrollUpdate = () => {
    if (!ticking) {
      ticking = true;
      window.requestAnimationFrame(updateOnScroll);
    }
  };

  window.addEventListener('scroll', requestScrollUpdate, { passive: true });
  window.addEventListener('resize', requestScrollUpdate);
  updateOnScroll();

  if (mobileNav) {
    const summary = mobileNav.querySelector('summary');
    const githubLink = mobileNav.querySelector('.mobile-nav__github');

    const syncExpandedState = () => {
      summary.setAttribute('aria-label', mobileNav.open ? 'Close navigation menu' : 'Open navigation menu');
      if (mobileNav.open && githubLink) {
        githubLink.classList.remove('is-active');
        githubLink.removeAttribute('aria-current');
      }
    };

    const closeMobileNav = (restoreFocus) => {
      if (!mobileNav.open) {
        return;
      }
      mobileNav.open = false;
      syncExpandedState();
      if (restoreFocus) {
        summary.focus();
      }
    };

    mobileNav.addEventListener('toggle', syncExpandedState);
    syncExpandedState();

    mobileNav.querySelectorAll('.mobile-nav__panel a').forEach((link) => {
      link.addEventListener('click', () => closeMobileNav(false));
    });

    doc.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && mobileNav.open) {
        closeMobileNav(true);
      }
    });

    doc.addEventListener('click', (event) => {
      if (mobileNav.open && !mobileNav.contains(event.target)) {
        closeMobileNav(false);
      }
    });
  }

  /* ------------------------------------------------------------------ */
  /* Copy buttons for install commands                                  */
  /* ------------------------------------------------------------------ */

  const liveRegion = doc.getElementById('live-region');

  const announce = (message) => {
    if (!liveRegion) {
      return;
    }
    liveRegion.textContent = '';
    window.setTimeout(() => {
      liveRegion.textContent = message;
    }, 40);
  };

  const fallbackCopy = (text) => {
    const textarea = doc.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.setAttribute('aria-hidden', 'true');
    textarea.style.position = 'fixed';
    textarea.style.top = '-9999px';
    textarea.style.left = '-9999px';
    doc.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    textarea.setSelectionRange(0, text.length);

    let succeeded = false;
    try {
      succeeded = doc.execCommand('copy');
    } catch (error) {
      succeeded = false;
    }

    textarea.remove();
    return succeeded;
  };

  const copyText = async (text) => {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (error) {
        // Fall through to the selection-based fallback.
      }
    }
    return fallbackCopy(text);
  };

  doc.querySelectorAll('[data-copy]').forEach((button) => {
    const target = doc.getElementById(button.dataset.copy);
    const label = button.querySelector('.copy-button__label');
    const copyName = button.dataset.copyName || 'command';
    let resetTimer = 0;

    if (!target) {
      return;
    }

    button.addEventListener('click', async () => {
      const text = target.textContent;
      const succeeded = await copyText(text);

      // Selection-based fallback moves focus to a temporary textarea; return it to the button.
      button.focus({ preventScroll: true });

      button.classList.toggle('is-copied', succeeded);
      button.classList.toggle('is-failed', !succeeded);
      if (label) {
        label.textContent = succeeded ? 'Copied!' : 'Copy failed';
      }

      announce(
        succeeded
          ? 'Copied ' + copyName + ' to clipboard.'
          : 'Could not copy ' + copyName + '. Select the command and copy it manually.'
      );

      window.clearTimeout(resetTimer);
      resetTimer = window.setTimeout(() => {
        button.classList.remove('is-copied', 'is-failed');
        if (label) {
          label.textContent = 'Copy';
        }
      }, 2200);
    });
  });

  /* ------------------------------------------------------------------ */
  /* Keyboard-accessible screenshot lightbox                            */
  /* ------------------------------------------------------------------ */

  const lightbox = doc.getElementById('lightbox');
  const triggers = Array.from(doc.querySelectorAll('[data-lightbox]'));

  if (lightbox && triggers.length) {
    const hasNativeDialog = typeof lightbox.showModal === 'function';
    if (!hasNativeDialog) {
      return;
    }

    const image = doc.getElementById('lightbox-image');
    const title = doc.getElementById('lightbox-title');
    const caption = doc.getElementById('lightbox-caption');
    const counter = doc.getElementById('lightbox-count');
    const status = doc.getElementById('lightbox-live');
    const closeButton = doc.getElementById('lightbox-close');
    const prevButton = doc.getElementById('lightbox-prev');
    const nextButton = doc.getElementById('lightbox-next');

    const items = triggers.map((trigger) => {
      const thumbnail = trigger.querySelector('img');
      return {
        trigger,
        src: trigger.getAttribute('href'),
        title: trigger.dataset.title || '',
        caption: trigger.dataset.caption || '',
        alt: thumbnail ? thumbnail.getAttribute('alt') || '' : '',
        width: thumbnail ? thumbnail.getAttribute('width') || '1360' : '1360',
        height: thumbnail ? thumbnail.getAttribute('height') || '860' : '860'
      };
    });

    let currentIndex = 0;
    let lastTrigger = null;

    const preloadNeighbours = () => {
      if (items.length < 2) {
        return;
      }
      const neighbours = [
        items[(currentIndex + 1) % items.length],
        items[(currentIndex - 1 + items.length) % items.length]
      ];
      for (const neighbour of neighbours) {
        const preload = new Image();
        preload.src = neighbour.src;
      }
    };

    const render = (index) => {
      currentIndex = (index + items.length) % items.length;
      const item = items[currentIndex];

      image.src = item.src;
      image.alt = item.alt;
      image.width = Number(item.width);
      image.height = Number(item.height);
      title.textContent = item.title;
      caption.textContent = item.caption;
      counter.textContent = currentIndex + 1 + ' / ' + items.length;

      if (status) {
        status.textContent = 'Screenshot ' + (currentIndex + 1) + ' of ' + items.length + ': ' + item.title;
      }

      preloadNeighbours();
    };

    const openLightbox = (index, trigger) => {
      lastTrigger = trigger;
      render(index);
      doc.documentElement.classList.add('lightbox-open');
      lightbox.showModal();
      closeButton.focus();
    };

    const closeLightbox = () => {
      if (lightbox.open) {
        lightbox.close();
      }
    };

    triggers.forEach((trigger, index) => {
      trigger.addEventListener('click', (event) => {
        // Keep modifier clicks and middle clicks behaving as normal links.
        if (
          event.defaultPrevented ||
          event.button !== 0 ||
          event.metaKey ||
          event.ctrlKey ||
          event.shiftKey ||
          event.altKey
        ) {
          return;
        }
        event.preventDefault();
        openLightbox(index, trigger);
      });
    });

    closeButton.addEventListener('click', closeLightbox);
    prevButton.addEventListener('click', () => render(currentIndex - 1));
    nextButton.addEventListener('click', () => render(currentIndex + 1));

    lightbox.addEventListener('click', (event) => {
      if (event.target === lightbox) {
        closeLightbox();
      }
    });

    lightbox.addEventListener('cancel', (event) => {
      event.preventDefault();
      closeLightbox();
    });

    lightbox.addEventListener('close', () => {
      doc.documentElement.classList.remove('lightbox-open');
      if (lastTrigger) {
        lastTrigger.focus({ preventScroll: true });
      }
    });

    lightbox.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowLeft') {
        event.preventDefault();
        render(currentIndex - 1);
      } else if (event.key === 'ArrowRight') {
        event.preventDefault();
        render(currentIndex + 1);
      } else if (event.key === 'Home') {
        event.preventDefault();
        render(0);
      } else if (event.key === 'End') {
        event.preventDefault();
        render(items.length - 1);
      } else if (event.key === 'Tab') {
        // Keep focus inside the modal even in browsers without full dialog trapping.
        const focusable = Array.from(lightbox.querySelectorAll('button:not([disabled])')).filter(
          (element) => element.offsetParent !== null
        );
        if (!focusable.length) {
          return;
        }
        const first = focusable[0];
        const last = focusable[focusable.length - 1];

        if (event.shiftKey && doc.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && doc.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    });
  }
})();
