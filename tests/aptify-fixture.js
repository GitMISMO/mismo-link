/* A made-up invoice laid out the way Aptify prints one (Microsoft Reporting Services: each label and value its own
   run of text, placed on the page, in deflated content streams). For the checks only: the company, people and numbers
   are invented. */
const zlib = require('zlib');
function aptifyFixture(o) {
  o = Object.assign({ order: '6301234', date: '12/14/2026', customer: '9800123', total: '$4,800.00', name: 'Pat Example', company: 'Example Lending Co.',
    street: ['12', ' Sample Way Suite ', '300'], city: 'Austin,TX,', zip: '78701' }, o || {});
  const esc = t => String(t).replace(/([\\()])/g, '\\$1');
  const r = (x, y, t) => 'q ' + x + ' ' + (y - 3) + ' 90 10.8 re W n\nBT /F4 7.999 Tf 0 0 0 rg 633.765 TL ' + x + ' ' + y + ' Td (' + esc(t) + ') Tj T* ET\nQ\n';
  const block = (x) => { let s = r(x, 682, o.name) + r(x, 673, o.company), sx = x;
    o.street.forEach(p => { s += r(sx, 658, p); sx += 14 + p.length * 3; }); return s + r(x, 649, o.city) + r(x + 42, 649, o.zip); };
  let c = r(389.736, 801.288, 'Invoice') + r(401.472, 772.272, 'Invoice Number:') + r(444.096, 755.712, 'Date:') + r(442.296, 740.952, 'Page:') +
    r(473.976, 755.712, o.date) + r(473.976, 770.904, o.order) + r(41.76, 760, '1919 M Street NW') + r(41.76, 750, 'Washington, DC') + r(80.928, 717.336, '(202) 5572700') + r(41.76, 717.336, 'Phone:') +
    block(353) + block(40) + r(353, 698, 'Ship To:') + r(40, 698, 'Bill To:') +
    r(41, 622, 'Customer ID #') + r(306, 622, 'Payment Terms') + r(53, 603, o.customer) + r(294, 603, 'Payment Upon Receipt') +
    r(32, 585, 'OrderID') + r(163, 585, 'Item Description') + r(382, 585, 'Extended') + r(31, 567, o.order) + r(131, 567, 'MISMO Link Model Explorer Subscription') + r(382, 567, o.total) +
    r(400, 480, 'Grand Total') + r(500, 480, o.total) + r(400, 465, 'Amount Due') + r(500, 465, o.total);
  const body = zlib.deflateSync(Buffer.from(c, 'latin1'));
  const objs = ['<< /Type /Catalog /Pages 2 0 R >>', '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F4 5 0 R >> >> /Contents 4 0 R >>', null, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'];
  const parts = [Buffer.from('%PDF-1.4\n', 'latin1')], offs = []; let len = parts[0].length;
  objs.forEach((ob, i) => { offs.push(len);
    const b = ob ? Buffer.from((i + 1) + ' 0 obj\n' + ob + '\nendobj\n', 'latin1')
      : Buffer.concat([Buffer.from((i + 1) + ' 0 obj\n<< /Length ' + body.length + ' /Filter /FlateDecode >>\nstream\n', 'latin1'), body, Buffer.from('\nendstream\nendobj\n', 'latin1')]);
    parts.push(b); len += b.length; });
  const xref = 'xref\n0 ' + (objs.length + 1) + '\n0000000000 65535 f \n' + offs.map(x => String(x).padStart(10, '0') + ' 00000 n \n').join('') +
    'trailer\n<< /Size ' + (objs.length + 1) + ' /Root 1 0 R >>\nstartxref\n' + len + '\n%%EOF\n';
  parts.push(Buffer.from(xref, 'latin1'));
  return Buffer.concat(parts);
}
module.exports = { aptifyFixture };
