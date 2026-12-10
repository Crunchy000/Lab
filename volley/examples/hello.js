// The smallest JavaScript user: one GET per iteration.
import { http } from "volley";

export default async function () {
  await http.get("/");
}
