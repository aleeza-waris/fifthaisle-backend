import { v2 as cloudinary } from 'cloudinary';

import { env } from './env.js';
import { ApiError } from '../utils/ApiError.js';

let initialized = false;

export function getCloudinaryClient() {
  const configuration = [
    env.CLOUDINARY_CLOUD_NAME,
    env.CLOUDINARY_API_KEY,
    env.CLOUDINARY_API_SECRET,
  ];

  if (configuration.some((value) => !value)) {
    throw new ApiError(
      503,
      'Cloudinary integration is not configured',
      null,
      'CLOUDINARY_NOT_CONFIGURED'
    );
  }

  if (!initialized) {
    cloudinary.config({
      cloud_name: env.CLOUDINARY_CLOUD_NAME,
      api_key: env.CLOUDINARY_API_KEY,
      api_secret: env.CLOUDINARY_API_SECRET,
      secure: true,
    });
    initialized = true;
  }

  return cloudinary;
}
