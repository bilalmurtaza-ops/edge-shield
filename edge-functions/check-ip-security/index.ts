import { createClient } from "https://esm.sh/@supabase/supabase-js@2.89.0";
import { buildEdgeConfig } from "../_shared/config.ts";
import type { DbClientLike, ServeInfoLike } from "../_shared/types.ts";
import { createVpnVault } from "../_shared/vpn-vault.ts";
import { createCheckIpSecurityHandler } from "./handler.ts";

const env = Deno.env.toObject();
const config = buildEdgeConfig(env);

const supabaseUrl = env.SUPABASE_URL ?? "";
const serviceRoleKey = env.SUPABASE_SERVICE_ROLE_KEY ?? "";
const serviceClient =
  supabaseUrl && serviceRoleKey
    ? (createClient(supabaseUrl, serviceRoleKey, {
        auth: { persistSession: false },
      }) as unknown as DbClientLike)
    : null;

const vpnVault = createVpnVault({
  tokenPool: config.proxyCheckTokens,
});

const handler = createCheckIpSecurityHandler({
  client: serviceClient,
  config,
  vpnVault,
});

Deno.serve((req: Request, info: Deno.ServeHandlerInfo) =>
  handler(req, info as unknown as ServeInfoLike),
);
