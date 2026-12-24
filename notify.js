const { Telegraf } = require("telegraf");
let bot = null;
function getBot() {
  if (!process.env.TELEGRAM_BOT_TOKEN) return null;
  if (!bot) bot = new Telegraf(process.env.TELEGRAM_BOT_TOKEN);
  return bot;
}
exports.notifyOwner = async message => {
  const b = getBot();
  const chatId = process.env.TELEGRAM_OWNER_CHAT_ID;
  if (!b || !chatId) return;
  await b.telegram.sendMessage(chatId, "❄️ <b>ICEMAN STORE</b>\n" + String(message).slice(0,3500), {parse_mode:"HTML"});
};
