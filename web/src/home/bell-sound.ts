/** A church bell from its five main tones: hum, prime, minor third, fifth and nominal. No recording. */
let audio: AudioContext | undefined;

export function strike(loud = 1) {
  audio ??= new AudioContext();
  const t = audio.currentTime;
  const out = audio.createGain();
  out.gain.value = 0.16 * loud;
  out.connect(audio.destination);
  for (const [ratio, level, seconds] of [
    [0.5, 0.7, 7],
    [1, 0.55, 5],
    [1.2, 0.6, 4],
    [1.5, 0.25, 3],
    [2, 0.8, 2.4],
    [2.67, 0.25, 1.3],
    [3.01, 0.2, 0.9],
  ] as const) {
    for (const beat of [-0.35, 0.35]) {
      const o = audio.createOscillator();
      const g = audio.createGain();
      o.frequency.value = 220 * ratio + beat;
      g.gain.setValueAtTime(0, t);
      g.gain.linearRampToValueAtTime(level / 3, t + 0.006);
      g.gain.exponentialRampToValueAtTime(0.0001, t + seconds);
      o.connect(g).connect(out);
      o.start(t);
      o.stop(t + seconds);
    }
  }
}
