using System;
using System.IO;

namespace Fixture {
    public class Program {
        public static void Main(string[] args) {
            var text = File.ReadAllText(args[0]);
            Console.WriteLine(text);
        }
    }
}
