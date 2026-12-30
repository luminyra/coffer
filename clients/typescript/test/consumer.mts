import { CofferClient, type HttpOptions } from '@luminyra/coffer'

declare const options: HttpOptions
new CofferClient(options).approvals()
// @ts-expect-error Outside the typed user API.
new CofferClient(options).approve('id')

import { waitForApproval } from '@luminyra/coffer'
const decision = await waitForApproval(new CofferClient(options), 'id', { digest: 'reviewed' })
decision.approval?.expires_at
