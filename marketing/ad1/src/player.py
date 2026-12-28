"""Keep Tunes in step with the film while its screenshot stays frozen."""
from functools import lru_cache

from PIL import Image, ImageDraw, ImageFont


@lru_cache(maxsize=2)
def _font(size):
    return ImageFont.truetype('/System/Library/Fonts/Avenir Next.ttc', size, index=5)


def _clear_label(frame, box):
    # Restore the translucent panel from the two clean scanlines around the ink.
    x, y, right, bottom = box
    size = right - x, bottom - y
    above = frame.crop((x, y - 1, right, y)).resize(size)
    below = frame.crop((x, bottom, right, bottom + 1)).resize(size)
    frame.paste(above, box)
    frame.paste(below, box, Image.linear_gradient('L').resize(size))


def _playback(frame, sec):
    # Reuse the captured fill and its antialiased end cap. During this shot
    # (1:09–1:14), the new playhead is always past the original at x=489.
    end = 342 + round(444 * sec / 151)
    cap = frame.crop((486, 471, 489, 477))
    frame.paste(frame.getpixel((360, 474)), (486, 471, end - 3, 477))
    frame.paste(cap, (end - 3, 471))
    minutes, seconds = divmod(int(sec), 60)
    ImageDraw.Draw(frame).text((938, 480), f'{minutes}:{seconds:02} / 2:31',
                               font=_font(13), anchor='rs', fill='#d0d4e5')


def animate_player(image: Image.Image, sec: float) -> Image.Image:
    """Return a fresh shutter.png plate for the Tunes shot at film time sec."""
    frame = image.copy()
    _clear_label(frame, (533, 284, 675, 312))
    _clear_label(frame, (867, 467, 941, 484))
    ImageDraw.Draw(frame).text((535, 304), 'VIFOR99.mp3', font=_font(24),
                               anchor='ls', fill='#f4f7ff')

    # At beat 123 the shutter fires at 1:11.56. Replace only the miniature
    # app inside the original toast, avoiding a recursive screenshot.
    frozen = frame.copy()
    _playback(frozen, 71.56)
    window = frozen.crop((323, 190, 957, 550))
    frame.paste(window.resize((129, 73), Image.Resampling.LANCZOS), (1068, 57))
    _playback(frame, sec)
    return frame
