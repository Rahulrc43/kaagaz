import { SarvamAIClient } from "sarvamai";
import { loadConfig } from "../src/config.js";

const config = loadConfig();
const client = new SarvamAIClient({ apiSubscriptionKey: config.sarvam.apiKey });

const response = await client.chat.completions({
  model: config.sarvam.chatModel,
  messages: [{ role: "user", content: "Say hello in Hindi, in one short sentence." }],
});

console.log(response.choices[0].message.content);
