namespace Glacier.Codec.Tests.Kat;

using System;
using System.IO;
using System.IO.Hashing;
using System.Security.Cryptography;
using System.Text;
using Glacier.Codec.Cryptography.Kdf;
using Glacier.Codec.Hashing.Blake3;
using Glacier.Codec.Hashing.XxHash3;
using Xunit;

public sealed class KdfAndHashKatTests
{
    [Theory]
    [InlineData("", 64, "786A02F742015903C6C6FD852552D272912F4740E15847618A86E217F71F5419D25E1031AFEE585313896444934EB04B903A685B1448B755D56F701AFE9BE2CE")]
    [InlineData("abc", 64, "BA80A53F981C4D0D6A2797B69F12F6E94C212F14685AC4B74B12BB6FDBFFA2D17D87C5392AAB792DC252D5DE4533CC9518D38AA8DBF1925AB92386EDD4009923")]
    [InlineData("abc", 1, "6B")]
    [InlineData("abc", 16, "CF4AB791C62B8D2B2109C90275287816")]
    public void Blake2bCore_Rfc7693_And_HashlibVectors_MatchExact(string ascii, int digestBytes, string expectedHex)
    {
        byte[] input = Encoding.ASCII.GetBytes(ascii);
        byte[] oneShot = new byte[digestBytes];
        Blake2bCore.ComputeHash(input, oneShot, digestBytes);
        Assert.Equal(expectedHex, Convert.ToHexString(oneShot));

        var streaming = new Blake2bCore(digestBytes);
        try
        {
            for (int i = 0; i < input.Length; i++)
            {
                streaming.Update(input.AsSpan(i, 1));
            }
            byte[] chunked = new byte[digestBytes];
            streaming.Finalize(chunked);
            Assert.Equal(expectedHex, Convert.ToHexString(chunked));
        }
        finally
        {
            streaming.Clear();
        }
    }

    [Theory]
    [InlineData(128, 32, "C3582F71EBB2BE66FA5DD750F80BAAE97554F3B015663C8BE377CFCB2488C1D1")]
    [InlineData(129, 64, "F59711D44A031D5F97A9413C065D1E614C417EDE998590325F49BAD2FD444D3E4418BE19AEC4E11449AC1A57207898BC57D76A1BCF3566292C20C683A5C4648F")]
    public void Blake2bCore_BoundaryLengths_MatchHashlibAndChunkedStreaming(int inputLen, int digestBytes, string expectedHex)
    {
        byte[] input = new byte[inputLen];
        for (int i = 0; i < inputLen; i++) input[i] = (byte)(i % 256);

        byte[] oneShot = new byte[digestBytes];
        Blake2bCore.ComputeHash(input, oneShot, digestBytes);
        Assert.Equal(expectedHex, Convert.ToHexString(oneShot));

        var streaming = new Blake2bCore(digestBytes);
        try
        {
            streaming.Update(input.AsSpan(0, 63));
            streaming.Update(input.AsSpan(63));
            byte[] chunked = new byte[digestBytes];
            streaming.Finalize(chunked);
            Assert.Equal(expectedHex, Convert.ToHexString(chunked));
        }
        finally
        {
            streaming.Clear();
        }
    }

    // Verified against phc-winner-argon2 / argon2-cffi (Type.ID), exercising ExecuteParallelPasses (p > 1 && segmentLen >= 64)
    [Theory]
    [InlineData("476C6163696572506172616C6C656C507764", "53616C74313233343536373839303132", 2, 4096, 4, 32, "1FBA949B6F40A5AA05FFB3269CDC0898EE251DF930B05EADD8B4A9584398F662")]
    [InlineData("476C6163696572506172616C6C656C507764", "53616C74313233343536373839303132", 2, 4096, 4, 64, "702BC8D23EB4A66A3EEA929AD928764561B8F3831D10DAE4FDF32DF3B78B766E4A5002A88158C634131F934DC9E712112B913519511E15F1F0E507075A8C6AB1")]
    [InlineData("", "30313233343536373839414243444546", 3, 256, 4, 16, "0163399E42BA979E0F287CA99A644781")]
    [InlineData("01020304", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 3, 1024, 2, 48, "0C48A4B9B568109740B8C96772D763ECD621F9DD2ED6AE2BE3EF63A3AAB9C9E151BE3025501E1C0385E5E0EE7A4F34BD")]
    public void Argon2id_ParallelAndVariableTagVectors_MatchReference(
        string pwdHex,
        string saltHex,
        int iterations,
        int memoryKb,
        int parallelism,
        int tagLength,
        string expectedHex)
    {
        byte[] pwd = Convert.FromHexString(pwdHex);
        byte[] salt = Convert.FromHexString(saltHex);
        byte[] derived = new byte[tagLength];

        using var kdf = new Argon2id(iterations, memoryKb, parallelism);
        kdf.DeriveKey(pwd, salt, derived);

        Assert.Equal(expectedHex, Convert.ToHexString(derived));
    }

    [Theory]
    [InlineData(0, "AF1349B9F5F9A1A6A0404DEA36DCC9499BCB25C9ADC112B7CC9A93CAE41F3262E00F03E7B69AF26B7FAAF09FCD333050338DDFE085B8CC869CA98B206C08243A26F5487789E8F660AFE6C99EF9E0C52B92E7393024A80459CF91F476F9FFDBDA7001C22E159B402631F277CA96F2DEFDF1078282314E763699A31C5363165421CCE14D")]
    [InlineData(1, "2D3ADEDFF11B61F14C886E35AFA036736DCD87A74D27B5C1510225D0F592E213C3A6CB8BF623E20CDB535F8D1A5FFB86342D9C0B64ACA3BCE1D31F60ADFA137B358AD4D79F97B47C3D5E79F179DF87A3B9776EF8325F8329886BA42F07FB138BB502F4081CBCEC3195C5871E6C23E2CC97D3C69A613EBA131E5F1351F3F1DA786545E5")]
    [InlineData(64, "4EED7141EA4A5CD4B788606BD23F46E212AF9CACEBACDC7D1F4C6DC7F2511B98FC9CC56CB831FFE33EA8E7E1D1DF09B26EFD2767670066AA82D023B1DFE8AB1B2B7FBB5B97592D46FFE3E05A6A9B592E2949C74160E4674301BC3F97E04903F8C6CF95B863174C33228924CDEF7AE47559B10B294ACD660666C4538833582B43F82D74")]
    [InlineData(1024, "42214739F095A406F3FC83DEB889744AC00DF831C10DAA55189B5D121C855AF71CF8107265ECDAF8505B95D8FCEC83A98A6A96EA5109D2C179C47A387FFBB404756F6EEAE7883B446B70EBB144527C2075AB8AB204C0086BB22B7C93D465EFC57F8D917F0B385C6DF265E77003B85102967486ED57DB5C5CA170BA441427ED9AFA684E")]
    public void Blake3_131ByteXofAndSeek_MatchesOfficialTestVectors(int inputLen, string expected131Hex)
    {
        byte[] input = new byte[inputLen];
        for (int i = 0; i < inputLen; i++) input[i] = (byte)(i % 251);

        using var hasher = new Blake3Hasher();
        hasher.Append(input);

        byte[] xof = new byte[131];
        hasher.GetCurrentHash(xof);
        Assert.Equal(expected131Hex, Convert.ToHexString(xof));

        byte[] expected = Convert.FromHexString(expected131Hex);
        byte[] seekSlice = new byte[67];
        hasher.FinalizeSeek(64, seekSlice);
        Assert.Equal(expected.AsSpan(64, 67).ToArray(), seekSlice);

        byte[] finalizedXof = new byte[131];
        hasher.Finalize(finalizedXof);
        Assert.Equal(expected, finalizedXof);
    }

    [Theory]
    [InlineData(0, 0u)]
    [InlineData(1, 0x9E3779B1u)]
    [InlineData(3, 0x12345678u)]
    [InlineData(17, 0u)]
    [InlineData(64, 0xCAFEBABEu)]
    [InlineData(1025, 0xDEADBEEFu)]
    public void XxHash32And64_MatchSystemIoHashing(int length, uint seed)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++) data[i] = (byte)((i * 37 + 11) & 0xFF);

        uint bcl32 = System.IO.Hashing.XxHash32.HashToUInt32(data, unchecked((int)seed));
        uint our32 = Glacier.Codec.Hashing.XxHash32.XxHash32.Hash(data, seed);
        Assert.Equal(bcl32, our32);

        ulong bcl64 = System.IO.Hashing.XxHash64.HashToUInt64(data, unchecked((long)seed));
        ulong our64 = Glacier.Codec.Hashing.XxHash32.XxHash32.Hash64(data, seed);
        Assert.Equal(bcl64, our64);
    }
}
