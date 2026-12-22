import { Router } from 'express';

import { authenticateAndAuthorize } from '../middleware/authenticate.js';
import { securityFilter } from '../middleware/securityFilter.js';

const usersRouter = Router();

// Legacy demo route: allows authenticated tenants and operators without granting operator privilege.
usersRouter.all('/', authenticateAndAuthorize(['operator', 'tenant']), securityFilter, (_req, res) => {
  const userData = { status: 'success', data: [] };
  return res.status(200).json(userData);
});

export { usersRouter };
