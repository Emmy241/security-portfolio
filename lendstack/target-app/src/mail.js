const nodemailer = require('nodemailer');
const { smtpUrl, mailFrom } = require('./config');

const transport = nodemailer.createTransport(smtpUrl);

async function sendMail(to, subject, text) {
  await transport.sendMail({ from: mailFrom, to: { name: '', address: to }, subject, text });
}

module.exports = { sendMail };
