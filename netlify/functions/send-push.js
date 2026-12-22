const crypto = require("crypto");

exports.handler = async function (event) {
  if (event.httpMethod !== "POST") {
    return { statusCode: 405, body: "Method Not Allowed" };
  }

  try {
    const { toToken, title, body } = JSON.parse(event.body || "{}");
    if (!toToken) {
      return { statusCode: 400, body: JSON.stringify({ error: "Missing toToken" }) };
    }

    const projectId = process.env.FIREBASE_PROJECT_ID;
    const clientEmail = process.env.FIREBASE_CLIENT_EMAIL;
    const privateKey = (process.env.FIREBASE_PRIVATE_KEY || "").replace(/\\n/g, "\n");

    const host = ["google", "apis", ".", "com"].join("");
    const scopeUrl = `https://www.${host}/auth/firebase.messaging`;
    const tokenUrl = `https://oauth2.${host}/token`;
    const fcmUrl = `https://fcm.${host}/v1/projects/${projectId}/messages:send`;

    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const claim = Buffer.from(JSON.stringify({
      iss: clientEmail,
      scope: scopeUrl,
      aud: tokenUrl,
      exp: now + 3600,
      iat: now
    })).toString("base64url");

    const sign = crypto.createSign("RSA-SHA256");
    sign.update(`${header}.${claim}`);
    const signature = sign.sign(privateKey, "base64url");
    const jwt = `${header}.${claim}.${signature}`;

    const tokenRes = await fetch(tokenUrl, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`
    });
    const tokenData = await tokenRes.json();

    const fcmRes = await fetch(fcmUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${tokenData.access_token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        message: {
          token: toToken,
          notification: { title: title || "Hi App", body: body || "New message" },
          android: { priority: "high" }
        }
      })
    });

    const fcmResult = await fcmRes.json();
    return { statusCode: 200, body: JSON.stringify(fcmResult) };
  } catch (err) {
    return { statusCode: 500, body: JSON.stringify({ error: err.message }) };
  }
};
 
