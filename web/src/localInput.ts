// toLocalInput is the local "YYYY-MM-DDTHH:mm" that <input type="datetime-local"> wants.
export const toLocalInput = (at: Date) => {
  const d = new Date(at);
  d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
  return d.toISOString().slice(0, 16);
};
