// Minimal strict JSON for background-mode meta objects. C# 5 compatible (host is built with the in-box csc.exe).
// Supports: objects (ordered), arrays, strings, integers (long), true/false/null. No floats, depth limit 8.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace AlKobri.Host
{
    public class BgJsonException : Exception { public BgJsonException(string m) : base(m) { } }

    public class BgObject
    {
        public readonly List<KeyValuePair<string, object>> Items = new List<KeyValuePair<string, object>>();
        public BgObject Set(string key, object value)
        {
            for (int i = 0; i < Items.Count; i++)
                if (Items[i].Key == key) { Items[i] = new KeyValuePair<string, object>(key, value); return this; }
            Items.Add(new KeyValuePair<string, object>(key, value));
            return this;
        }
        public bool Has(string key) { for (int i = 0; i < Items.Count; i++) if (Items[i].Key == key) return true; return false; }
        public object Get(string key) { for (int i = 0; i < Items.Count; i++) if (Items[i].Key == key) return Items[i].Value; return null; }
        public string GetString(string key) { return Get(key) as string; }
        public bool TryGetLong(string key, out long v)
        {
            object o = Get(key);
            if (o is long) { v = (long)o; return true; }
            v = 0; return false;
        }
    }

    public static class BgJson
    {
        const int MaxDepth = 8;

        public static BgObject ParseObject(string s)
        {
            int i = 0;
            SkipWs(s, ref i);
            object v = ParseValue(s, ref i, 0);
            SkipWs(s, ref i);
            if (i != s.Length) throw new BgJsonException("trailing data");
            BgObject o = v as BgObject;
            if (o == null) throw new BgJsonException("meta must be an object");
            return o;
        }

        static void SkipWs(string s, ref int i)
        {
            while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++;
        }

        static object ParseValue(string s, ref int i, int depth)
        {
            if (depth > MaxDepth) throw new BgJsonException("too deep");
            if (i >= s.Length) throw new BgJsonException("unexpected end");
            char c = s[i];
            if (c == '{')
            {
                i++;
                BgObject o = new BgObject();
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == '}') { i++; return o; }
                while (true)
                {
                    SkipWs(s, ref i);
                    if (i >= s.Length || s[i] != '"') throw new BgJsonException("key expected");
                    string k = ParseString(s, ref i);
                    SkipWs(s, ref i);
                    if (i >= s.Length || s[i] != ':') throw new BgJsonException("colon expected");
                    i++;
                    SkipWs(s, ref i);
                    o.Set(k, ParseValue(s, ref i, depth + 1));
                    SkipWs(s, ref i);
                    if (i >= s.Length) throw new BgJsonException("unexpected end");
                    if (s[i] == ',') { i++; continue; }
                    if (s[i] == '}') { i++; return o; }
                    throw new BgJsonException("bad object");
                }
            }
            if (c == '[')
            {
                i++;
                List<object> a = new List<object>();
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ']') { i++; return a; }
                while (true)
                {
                    SkipWs(s, ref i);
                    a.Add(ParseValue(s, ref i, depth + 1));
                    SkipWs(s, ref i);
                    if (i >= s.Length) throw new BgJsonException("unexpected end");
                    if (s[i] == ',') { i++; continue; }
                    if (s[i] == ']') { i++; return a; }
                    throw new BgJsonException("bad array");
                }
            }
            if (c == '"') return ParseString(s, ref i);
            if (c == 't' && string.CompareOrdinal(s, i, "true", 0, 4) == 0) { i += 4; return true; }
            if (c == 'f' && string.CompareOrdinal(s, i, "false", 0, 5) == 0) { i += 5; return false; }
            if (c == 'n' && string.CompareOrdinal(s, i, "null", 0, 4) == 0) { i += 4; return null; }
            if (c == '-' || (c >= '0' && c <= '9'))
            {
                int st = i;
                if (s[i] == '-') i++;
                int digits = 0;
                while (i < s.Length && s[i] >= '0' && s[i] <= '9') { i++; digits++; }
                if (digits == 0) throw new BgJsonException("bad number");
                if (i < s.Length && (s[i] == '.' || s[i] == 'e' || s[i] == 'E')) throw new BgJsonException("only integers allowed");
                string num = s.Substring(st, i - st);
                if (digits > 1 && (num[0] == '0' || (num[0] == '-' && num[1] == '0'))) throw new BgJsonException("leading zero");
                long v;
                if (!long.TryParse(num, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out v)) throw new BgJsonException("number out of range");
                return v;
            }
            throw new BgJsonException("unexpected character");
        }

        static string ParseString(string s, ref int i)
        {
            i++; // opening quote
            StringBuilder sb = new StringBuilder();
            while (true)
            {
                if (i >= s.Length) throw new BgJsonException("unterminated string");
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c < 0x20) throw new BgJsonException("control character in string");
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) throw new BgJsonException("bad escape");
                char e = s[i++];
                switch (e)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        if (i + 4 > s.Length) throw new BgJsonException("bad unicode escape");
                        int code;
                        if (!int.TryParse(s.Substring(i, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out code)) throw new BgJsonException("bad unicode escape");
                        sb.Append((char)code); i += 4; break;
                    default: throw new BgJsonException("bad escape");
                }
            }
        }

        public static string Write(object v)
        {
            StringBuilder sb = new StringBuilder();
            WriteValue(sb, v);
            return sb.ToString();
        }

        static void WriteValue(StringBuilder sb, object v)
        {
            if (v == null) { sb.Append("null"); return; }
            if (v is string) { WriteString(sb, (string)v); return; }
            if (v is bool) { sb.Append((bool)v ? "true" : "false"); return; }
            if (v is int) { sb.Append(((int)v).ToString(CultureInfo.InvariantCulture)); return; }
            if (v is long) { sb.Append(((long)v).ToString(CultureInfo.InvariantCulture)); return; }
            BgObject o = v as BgObject;
            if (o != null)
            {
                sb.Append('{');
                for (int i = 0; i < o.Items.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    WriteString(sb, o.Items[i].Key); sb.Append(':'); WriteValue(sb, o.Items[i].Value);
                }
                sb.Append('}'); return;
            }
            List<object> a = v as List<object>;
            if (a != null)
            {
                sb.Append('[');
                for (int i = 0; i < a.Count; i++) { if (i > 0) sb.Append(','); WriteValue(sb, a[i]); }
                sb.Append(']'); return;
            }
            throw new BgJsonException("unsupported value type " + v.GetType().Name);
        }

        static void WriteString(StringBuilder sb, string s)
        {
            sb.Append('"');
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }
    }
}
