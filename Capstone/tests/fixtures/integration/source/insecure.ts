// This file is intentionally insecure. Dummy data only.
const api_key = "dummy-fixture-key-NOT-REAL-12345";
export function search(req: any, db: any) {
  return db.query(`SELECT * FROM users WHERE name=${req.query.name}`);
}
