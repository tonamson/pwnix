// Keep the complete JSON request below the API's 1 MiB limit, including text.
export const MAX_CHAT_IMAGES = 3;
const ENCODED_BUDGET = 900_000;
const MAX_SOURCE_BYTES = 16 * 1024 * 1024;

async function encodePhoto(file: File, budget: number): Promise<string> {
  if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type) || file.size > MAX_SOURCE_BYTES) {
    throw new Error('invalidImage');
  }
  const image = await createImageBitmap(file);
  try {
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('invalidImage');
    // Re-encode pixels only, without filenames or EXIF location metadata.
    for (const edge of [1920, 1440, 1080, 800, 540]) {
      const scale = Math.min(1, edge / Math.max(image.width, image.height));
      canvas.width = Math.max(1, Math.round(image.width * scale));
      canvas.height = Math.max(1, Math.round(image.height * scale));
      ctx.fillStyle = '#fff';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(image, 0, 0, canvas.width, canvas.height);
      if (file.type === 'image/png') {
        const png = canvas.toDataURL('image/png');
        if (png.length <= budget) return png;
      }
      const jpeg = canvas.toDataURL('image/jpeg', 0.87);
      if (jpeg.length <= budget) return jpeg;
    }
    throw new Error('invalidImage');
  } finally {
    image.close();
  }
}

export async function addChatImages(current: string[], files: File[]): Promise<string[]> {
  if (current.length + files.length > MAX_CHAT_IMAGES) throw new Error('tooManyImages');
  const next = [...current];
  const budget = ENCODED_BUDGET / MAX_CHAT_IMAGES;
  for (const file of files) next.push(await encodePhoto(file, budget));
  return next;
}
