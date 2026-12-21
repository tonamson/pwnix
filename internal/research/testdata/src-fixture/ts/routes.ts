import express from 'express';
import { getUser } from '../js/app';

export class ApiController {
  health(): string {
    return 'ok';
  }
}

export function fetchRemote(url: string): Promise<Response> {
  return fetch(url);
}

const router = express.Router();
router.post('/api/items', createItem);
