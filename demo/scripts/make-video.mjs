/**
 * Turn raw.webm + marks.json into the final MP4: proving segments (shown with an on-screen
 * fast-forward badge) are compressed to ~FF_SECONDS each, everything else plays at real speed.
 *
 *   node scripts/make-video.mjs <dir> [out.mp4]
 */
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

const dir = process.argv[2] ?? "video";
const out = process.argv[3] ?? `${dir}/zero-demo.mp4`;
const FF_SECONDS = 3.5;
const probe = (f) => Number(execFileSync("ffprobe", ["-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", f]).toString());
const { marks: rawMarks } = JSON.parse(readFileSync(`${dir}/marks.json`, "utf8"));
// recording starts before the script's clock does; shift marks by the difference
const total = probe(`${dir}/raw.webm`);
const offset = total - JSON.parse(readFileSync(`${dir}/marks.json`, "utf8")).total;
const marks = rawMarks.map(([a, b]) => [a + offset, b + offset]);

// build [start, end, speed] segments covering the whole recording
const segs = [];
let cursor = 0;
for (const [a, b] of marks) {
  if (a > cursor) segs.push([cursor, a, 1]);
  segs.push([a, b, Math.max(1, (b - a) / FF_SECONDS)]);
  cursor = b;
}
segs.push([cursor, total, 1]);

const filters = segs.map(([a, b, s], i) => `[0:v]trim=start=${a.toFixed(3)}:end=${b.toFixed(3)},setpts=(PTS-STARTPTS)/${s.toFixed(3)}[v${i}]`);
const concat = segs.map((_, i) => `[v${i}]`).join("") + `concat=n=${segs.length}:v=1:a=0,fps=30,format=yuv420p[out]`;

execFileSync("ffmpeg", [
  "-y", "-loglevel", "error", "-i", `${dir}/raw.webm`,
  "-filter_complex", [...filters, concat].join(";"),
  "-map", "[out]", "-c:v", "libx264", "-preset", "slow", "-crf", "18", "-movflags", "+faststart", out,
], { stdio: "inherit" });

console.log(`${out}: ${probe(out).toFixed(1)}s (raw ${total.toFixed(1)}s), speed-ups: ${segs.filter((s) => s[2] > 1).map((s) => `x${s[2].toFixed(1)}`).join(", ")}`);
