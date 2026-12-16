export {
  callFunction,
  invokeWithRetry,
  type FunctionError,
  type FunctionResult,
} from "../../sdk/client.ts";

export const FN = {
  attestV4: (import.meta.env.VITE_FN_ATTEST_V4 as string | undefined) ?? "",
  attestV6: (import.meta.env.VITE_FN_ATTEST_V6 as string | undefined) ?? "",
  checkIp: (import.meta.env.VITE_FN_CHECK_IP as string | undefined) ?? "",
  verifySession: (import.meta.env.VITE_FN_VERIFY_SESSION as string | undefined) ?? "",
  checkQuota: (import.meta.env.VITE_FN_CHECK_QUOTA as string | undefined) ?? "",
  protectedAction: (import.meta.env.VITE_FN_PROTECTED_ACTION as string | undefined) ?? "",
};
