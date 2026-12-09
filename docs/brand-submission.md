# Submitting the icon to home-assistant/brands

HACS and Home Assistant show a generic icon until the brand is added to the
[`home-assistant/brands`](https://github.com/home-assistant/brands) repository.
The ready-to-use images are in [`brand/`](../brand).

## Files

Custom (non-core) integrations go under `custom_integrations/<domain>/`:

```
custom_integrations/vm_homenet_guard/icon.png      # 256x256  (brand/icon.png)
custom_integrations/vm_homenet_guard/icon@2x.png   # 512x512  (brand/icon@2x.png)
custom_integrations/vm_homenet_guard/logo.png      # optional (brand/logo.png)
custom_integrations/vm_homenet_guard/logo@2x.png   # optional (brand/logo@2x.png)
```

Requirements the repo's CI enforces: PNG, square icons, transparent background,
trimmed to the content, `@2x` exactly double the base size. The images in
`brand/` already meet these.

## Steps

1. Fork `home-assistant/brands`.
2. Create `custom_integrations/vm_homenet_guard/` and copy the four PNGs from `brand/` into it (dropping the `brand/` prefix).
3. Commit and open a PR titled `Add vm_homenet_guard`.
4. Once merged, the icon appears in HACS and on the integration page automatically (no release needed).

The `.svg` sources are kept in `brand/` so the images can be regenerated:

```bash
python -c "import cairosvg; cairosvg.svg2png(url='brand/icon.svg', write_to='brand/icon.png', output_width=256, output_height=256)"
```
