# SQLHelm website

Promotional landing page for [SQLHelm](https://github.com/swaroopwayadande/sqlhelm). This orphan `website` branch contains only the static site: plain HTML, CSS, and JavaScript with no framework, build step, analytics, or trackers. Screenshots in `assets/screenshots/` are losslessly compressed copies from `master`.

## Preview locally

From the root of the `website` branch:

```sh
python3 -m http.server 8000
```

Open <http://localhost:8000/>. All paths are relative, so the site also works when served from a subpath such as `/sqlhelm/`.

## Deploy with GitHub Pages

Push the `website` branch, then in the repository open **Settings > Pages > Deploy from a branch** and choose **website** with **/ (root)** as the folder. `.nojekyll` is included so GitHub Pages serves the files as-is.
