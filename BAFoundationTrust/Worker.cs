using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Security.Extensions;

namespace BAFoundationTrust {
    
    public static class Worker
    {
        public static int Run(string[] Arguments)
        {
            Stream rootCAStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("BAFoundationTrust.below-average-Root-CA.crt")!;
            byte[] rootCABytes = new byte[rootCAStream.Length];
            rootCAStream.ReadExactly(rootCABytes, 0, (int)rootCAStream.Length);
            X509Certificate2 rootCACert = X509CertificateLoader.LoadCertificate(rootCABytes);
            var caStore = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            caStore.Open(OpenFlags.ReadOnly);

            bool rootFound = false;
            foreach (X509Certificate2 cert in caStore.Certificates)
            {
                if (cert.Thumbprint != rootCACert.Thumbprint) continue;
                if (cert.RawData.SequenceEqual(rootCACert.RawData))
                {
                    rootFound = true;
                    break;
                }
            }
            caStore.Close();

            if (!rootFound)
            {
                try
                {
                    caStore.Open(OpenFlags.ReadWrite);
                    caStore.Add(rootCACert);
                    caStore.Close();
                }
                catch
                {
                    ProcessStartInfo psiRelaunch = new()
                    {
                        FileName = Environment.ProcessPath,
                        WorkingDirectory = Environment.CurrentDirectory,
                        UseShellExecute = true,
                        Verb = "RunAs"
                    };
                    try
                    {
                        Process.Start(psiRelaunch)?.WaitForExit();
                    }
                    catch { }
                }
            }

            if (Arguments.Length == 0) return 0;
            if (!File.Exists(Arguments[0])) return 1000;

            FileStream fs;
            try
            {
                fs = File.Open(Arguments[0], FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            } 
            catch
            {
                return 1006;
            }
            FileSignatureInfo fsi;
            try
            {
                fsi = FileSignatureInfo.GetFromFileStream(fs);
                fs.Close();
            }
            catch
            {
                return 1007;
            }

            if (fsi.SigningCertificate == null) return 1001;
            if (fsi.State == SignatureState.Invalid) return 1008;

            X509Chain chain = new();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid | X509VerificationFlags.IgnoreEndRevocationUnknown;
            chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(3);
            chain.ChainPolicy.CustomTrustStore.Add(rootCACert);

            if (!chain.Build(fsi.SigningCertificate)) return 1002;
            if (!chain.ChainElements[^1].Certificate.RawData.SequenceEqual(rootCACert.RawData)) return 1003;

            if (!Arguments.Contains("/VerifyIntegrityOnly"))
            {
                ProcessStartInfo psi = new()
                {
                    FileName = Arguments[0],
                    Arguments = string.Join(' ', Arguments[1..]),
                    WorkingDirectory = Environment.CurrentDirectory,
                    UseShellExecute = true
                };
                try
                {
                    Process.Start(psi);
                }
                catch
                {
                    return 1004;
                }
            }

            return 0;
        }
    }
}